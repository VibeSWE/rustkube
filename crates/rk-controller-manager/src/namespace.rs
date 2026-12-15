//! Namespace lifecycle controller (upstream `pkg/controller/namespace/` +
//! `deletion/namespaced_resources_deleter.go`).
//!
//! For every namespace with a `deletionTimestamp` the controller:
//!
//! 1. marks `status.phase = Terminating` (idempotent);
//! 2. returns immediately unless the `kubernetes` spec finalizer is present
//!    (third-party finalizers are never touched; active namespaces are never
//!    touched);
//! 3. deletes every object of every namespaced resource in the
//!    [`ResourceRegistry`] (honouring objects already being deleted), then
//!    re-lists to estimate what remains and which finalizers block it.
//!    Both listings follow `metadata.continue` through EVERY page (an
//!    empty page 1 with a `continue` token proves nothing). A
//!    resource whose `LIST` answers `405 MethodNotAllowed` is NOT assumed
//!    empty: its content is removed with a collection `DELETE`, whose OWN
//!    response is the verification — every object it returns (deleted or
//!    still terminating, e.g. held by a finalizer) counts as remaining, a
//!    bare `Status` proves nothing, and the resource only counts as empty
//!    once a later collection `DELETE` returns an EMPTY list (or the
//!    resource supports neither verb) — upstream
//!    `deleteAllContentForGroupVersionResource`;
//! 4. publishes the five upstream deletion conditions
//!    (`NamespaceDeletionDiscoveryFailure`,
//!    `NamespaceDeletionGroupVersionParsingFailure`,
//!    `NamespaceDeletionContentFailure`, `NamespaceContentRemaining`,
//!    `NamespaceFinalizersRemaining`);
//! 5. once nothing remains, removes **only** `kubernetes` from
//!    `spec.finalizers` through the `/finalize` subresource.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::{Namespace, NamespaceCondition, NamespaceStatus};
use rk_api_meta::{DeleteOptions, ListMeta, Preconditions, Time};
use rk_client_api::{
    CollectionRef, DeleteCollectionOptions, DeleteCollectionResult, GetOptions, ListOptions,
    NamespaceScope, ObjectRef, RawObject, ResourceObject, RkClient, Subresource, UpdateOptions,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
};
use rk_informer::{Lister, ObjectKey, SharedIndexInformer};

use crate::registry::{ResourceInfo, ResourceRegistry};
use crate::resource::{Kube, decode_object_meta};
use crate::sink::DeleteCollectionSink;
use crate::util::{ControllerContext, client_err, is_conflict, is_not_found};

/// What the delete pass could do for one resource (decides how a
/// `405` on the verification `LIST` is interpreted).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum DeletePass {
    /// Listed and deleted item by item.
    Listed,
    /// Resource not served (`404`): nothing can exist.
    NotServed,
    /// `LIST` not allowed; a collection `DELETE` was issued and its response
    /// (already recorded in the report) is the verification.
    CollectionDeleted,
    /// Neither `LIST` nor collection `DELETE` is allowed.
    Unsupported,
    /// The pass failed (already recorded as a content error).
    Failed,
}

type NsObj = Kube<Namespace>;

/// Items requested per namespace-content `LIST` page.
const CONTENT_PAGE_SIZE: i64 = 500;
/// Safety cap on the pages of ONE content listing: a server that keeps
/// handing out `continue` tokens never makes the namespace look empty.
const MAX_CONTENT_PAGES: usize = 10_000;
/// `410 Expired` continuations tolerated (each restarts from page 1).
const MAX_EXPIRED_RESTARTS: usize = 3;
/// Mixed-`resourceVersion` listings tolerated (each restarts from page 1).
const MAX_INCONSISTENT_RESTARTS: usize = 3;

/// Why a paged namespace-content listing did not complete.
#[derive(Debug)]
enum ContentListError {
    /// The FIRST page failed: the only error whose `404` / `405` says
    /// something about the resource itself (unserved / unlistable).
    Client(rk_client_api::ClientError),
    /// A CONTINUATION page failed (other than a retried `410 Expired`):
    /// pages already seen prove the resource is served and listable, so
    /// even a `404` / `405` here is a listing failure — never "unserved".
    Continuation(rk_client_api::ClientError),
    /// A paginated listing whose pages do not share ONE non-empty
    /// `resourceVersion` (`(first page, offending page)`): its pages are
    /// not one snapshot, so objects created in between can be missed.
    Inconsistent(String, String),
    /// More than [`MAX_CONTENT_PAGES`] pages: the listing never ended.
    Truncated,
}

impl core::fmt::Display for ContentListError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Client(e) => write!(f, "{e}"),
            Self::Continuation(e) => write!(f, "continuation page failed: {e}"),
            Self::Inconsistent(first, page) => write!(
                f,
                "paginated listing is not one snapshot (first page at resourceVersion {first:?}, later page at {page:?})"
            ),
            Self::Truncated => write!(
                f,
                "listing did not terminate within {MAX_CONTENT_PAGES} pages"
            ),
        }
    }
}

/// Checks that one page of a paginated listing belongs to the same
/// snapshot as page 1: a paginated listing (any page carrying
/// `metadata.continue`, or any continuation page) needs page 1 to report a
/// non-empty `resourceVersion`, and every continuation page must report
/// EXACTLY that one. `first` is `None` while page 1 is checked.
fn consistent_page(
    first: Option<&str>,
    page_rv: &str,
    has_more: bool,
) -> Result<(), ContentListError> {
    match first {
        None if has_more && page_rv.is_empty() => Err(ContentListError::Inconsistent(
            String::new(),
            page_rv.to_owned(),
        )),
        Some(first) if first.is_empty() || first != page_rv => Err(ContentListError::Inconsistent(
            first.to_owned(),
            page_rv.to_owned(),
        )),
        _ => Ok(()),
    }
}

/// `kubernetes` namespace spec finalizer.
pub const FINALIZER_KUBERNETES: &str = "kubernetes";
/// `Terminating` namespace phase.
pub const PHASE_TERMINATING: &str = "Terminating";
/// `Active` namespace phase.
pub const PHASE_ACTIVE: &str = "Active";
/// Default content-remaining requeue delay (upstream estimates a wait from
/// graceful termination periods; tests use a short fixed delay).
pub const DEFAULT_CONTENT_REQUEUE: Duration = Duration::from_secs(1);

/// Namespace deletion condition types.
pub mod cond {
    /// Discovery of namespaced resources failed.
    pub const DISCOVERY_FAILURE: &str = "NamespaceDeletionDiscoveryFailure";
    /// Group/version parsing failed.
    pub const GV_PARSING_FAILURE: &str = "NamespaceDeletionGroupVersionParsingFailure";
    /// Deleting content failed.
    pub const CONTENT_FAILURE: &str = "NamespaceDeletionContentFailure";
    /// Content still remains.
    pub const CONTENT_REMAINING: &str = "NamespaceContentRemaining";
    /// Remaining content has finalizers.
    pub const FINALIZERS_REMAINING: &str = "NamespaceFinalizersRemaining";
}

/// Result of one content-deletion pass.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeletionReport {
    /// Discovery error, if any.
    pub discovery_error: Option<String>,
    /// Per-resource deletion errors.
    pub content_errors: Vec<String>,
    /// `group-resource -> remaining instance count`.
    pub remaining_resources: BTreeMap<String, usize>,
    /// `finalizer -> instance count` across remaining content.
    pub remaining_finalizers: BTreeMap<String, usize>,
}

impl DeletionReport {
    /// `true` when the namespace may be finalized.
    #[must_use]
    pub fn content_gone(&self) -> bool {
        self.discovery_error.is_none()
            && self.content_errors.is_empty()
            && self.remaining_resources.is_empty()
    }

    fn merge(&mut self, other: Self) {
        if self.discovery_error.is_none() {
            self.discovery_error = other.discovery_error;
        }
        self.content_errors.extend(other.content_errors);
        for (k, v) in other.remaining_resources {
            *self.remaining_resources.entry(k).or_insert(0) += v;
        }
        for (k, v) in other.remaining_finalizers {
            *self.remaining_finalizers.entry(k).or_insert(0) += v;
        }
    }
}

fn is_pods(info: &ResourceInfo) -> bool {
    info.gvr.group.is_empty() && info.gvr.resource == "pods"
}

fn group_resource(info: &ResourceInfo) -> String {
    if info.gvr.group.is_empty() {
        info.gvr.resource.clone()
    } else {
        format!("{}.{}", info.gvr.resource, info.gvr.group)
    }
}

fn cond_value(
    type_: &str,
    status: &str,
    reason: &str,
    message: String,
    now: Time,
) -> NamespaceCondition {
    NamespaceCondition {
        type_: type_.to_owned(),
        status: status.to_owned(),
        last_transition_time: now,
        reason: reason.to_owned(),
        message,
    }
}

/// Upstream `conditionUpdater.ProcessDiscoverResourcesErr` /
/// `ProcessContentTotals` / `ProcessDeleteContentErr`: builds the five
/// deletion conditions from a [`DeletionReport`].
#[must_use]
pub fn deletion_conditions(report: &DeletionReport, now: Time) -> Vec<NamespaceCondition> {
    let mut out = Vec::with_capacity(5);
    out.push(match &report.discovery_error {
        Some(e) => cond_value(
            cond::DISCOVERY_FAILURE,
            "True",
            "DiscoveryFailed",
            format!("Discovery failed for some groups: {e}"),
            now,
        ),
        None => cond_value(
            cond::DISCOVERY_FAILURE,
            "False",
            "ResourcesDiscovered",
            "All resources successfully discovered".to_owned(),
            now,
        ),
    });
    out.push(cond_value(
        cond::GV_PARSING_FAILURE,
        "False",
        "ParsedGroupVersions",
        "All legacy kube types successfully parsed".to_owned(),
        now,
    ));
    out.push(if report.content_errors.is_empty() {
        cond_value(
            cond::CONTENT_FAILURE,
            "False",
            "ContentDeleted",
            "All content successfully deleted, may be waiting on finalization".to_owned(),
            now,
        )
    } else {
        cond_value(
            cond::CONTENT_FAILURE,
            "True",
            "ContentDeletionFailed",
            format!(
                "Failed to delete all resource types, {} remaining: {}",
                report.content_errors.len(),
                report.content_errors.join(", ")
            ),
            now,
        )
    });
    out.push(if report.remaining_resources.is_empty() {
        cond_value(
            cond::CONTENT_REMAINING,
            "False",
            "ContentRemoved",
            "All content successfully removed".to_owned(),
            now,
        )
    } else {
        // pkg/controller/namespace/deletion/status_condition_utils.go:109:
        // `"%s.%s has %d resource instances", gvr.Resource, gvr.Group`
        // (so a core resource reads `configmaps. has ...`), zero counts
        // skipped, the formatted entries sorted.
        let mut parts: Vec<String> = report
            .remaining_resources
            .iter()
            .filter(|&(_, &n)| n > 0)
            .map(|(gr, n)| {
                let (resource, group) = gr.split_once('.').unwrap_or((gr.as_str(), ""));
                format!("{resource}.{group} has {n} resource instances")
            })
            .collect();
        parts.sort_unstable();
        cond_value(
            cond::CONTENT_REMAINING,
            "True",
            "SomeResourcesRemain",
            format!("Some resources are remaining: {}", parts.join(", ")),
            now,
        )
    });
    out.push(if report.remaining_finalizers.is_empty() {
        cond_value(
            cond::FINALIZERS_REMAINING,
            "False",
            "ContentHasNoFinalizers",
            "All content-preserving finalizers finished".to_owned(),
            now,
        )
    } else {
        let parts: Vec<String> = report
            .remaining_finalizers
            .iter()
            .map(|(f, n)| format!("{f} in {n} resource instances"))
            .collect();
        cond_value(
            cond::FINALIZERS_REMAINING,
            "True",
            "SomeFinalizersRemain",
            format!(
                "Some content in the namespace has finalizers remaining: {}",
                parts.join(", ")
            ),
            now,
        )
    });
    out
}

/// Merges `fresh` conditions into `status`, preserving
/// `lastTransitionTime` when a condition's status is unchanged.
pub fn merge_conditions(status: &mut NamespaceStatus, fresh: Vec<NamespaceCondition>) {
    for mut c in fresh {
        match status.conditions.iter_mut().find(|x| x.type_ == c.type_) {
            Some(existing) => {
                if existing.status == c.status {
                    c.last_transition_time = existing.last_transition_time;
                }
                *existing = c;
            }
            None => status.conditions.push(c),
        }
    }
}

/// Records what a collection `DELETE` response proves is still present.
///
/// Fails closed: every object in a returned `List` counts as remaining
/// (a deleted object can not be told apart from one that is merely
/// terminating — e.g. held by a finalizer — so only a LATER, EMPTY list
/// proves the collection is gone), a `List` carrying a non-empty
/// `metadata.continue` is a PARTIAL answer whose later pages are unseen
/// (it counts at least one more remaining object, so the namespace is only
/// proven empty by a response with no items AND no `continue`), and a
/// `Status` response proves nothing about remaining objects at all.
fn record_collection_remaining(
    info: &ResourceInfo,
    result: &DeleteCollectionResult,
    report: &mut DeletionReport,
) {
    match result {
        DeleteCollectionResult::List(list) => {
            record_remaining(info, &list.items, report);
            record_unseen_pages(info, &list.metadata, report);
        }
        DeleteCollectionResult::Status(_) => report.content_errors.push(format!(
            "{}: collection delete returned a Status; remaining content cannot be verified",
            group_resource(info)
        )),
    }
}

/// A list response with a non-empty `metadata.continue` has unseen later
/// pages: count them as remaining (`remainingItemCount` when the server
/// reports a positive one, otherwise at least one), never as empty.
fn record_unseen_pages(info: &ResourceInfo, meta: &ListMeta, report: &mut DeletionReport) {
    if meta.continue_.is_empty() {
        return;
    }
    let unseen = meta
        .remaining_item_count
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n > 0)
        .unwrap_or(1);
    *report
        .remaining_resources
        .entry(group_resource(info))
        .or_insert(0) += unseen;
}

/// Adds `items` to the remaining-content totals (and their finalizers).
fn record_remaining(info: &ResourceInfo, items: &[RawObject], report: &mut DeletionReport) {
    if items.is_empty() {
        return;
    }
    *report
        .remaining_resources
        .entry(group_resource(info))
        .or_insert(0) += items.len();
    for raw in items {
        match decode_object_meta(&raw.body) {
            Ok(meta) => {
                for f in &meta.finalizers {
                    *report.remaining_finalizers.entry(f.clone()).or_insert(0) += 1;
                }
            }
            Err(e) => report
                .content_errors
                .push(format!("{}: {e}", group_resource(info))),
        }
    }
}

/// Namespace reconciler.
pub struct NamespaceController<C, S> {
    ctx: ControllerContext<C, S>,
    ns_lister: Lister<NsObj>,
    registry: ResourceRegistry,
    propagation: String,
    requeue: Duration,
}

impl<C, S> core::fmt::Debug for NamespaceController<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NamespaceController")
            .field("propagation", &self.propagation)
            .field("requeue", &self.requeue)
            .finish_non_exhaustive()
    }
}

impl<C, S> NamespaceController<C, S>
where
    C: RkClient + Clone + 'static,
    S: DeleteCollectionSink + Clone + 'static,
{
    /// Creates the reconciler.
    #[must_use]
    pub fn new(
        ctx: ControllerContext<C, S>,
        ns_informer: &SharedIndexInformer<NsObj>,
        registry: ResourceRegistry,
    ) -> Self {
        Self {
            ctx,
            ns_lister: ns_informer.lister(),
            registry,
            propagation: "Background".to_owned(),
            requeue: DEFAULT_CONTENT_REQUEUE,
        }
    }

    /// Overrides the content-remaining requeue delay.
    #[must_use]
    pub const fn with_requeue(mut self, delay: Duration) -> Self {
        self.requeue = delay;
        self
    }

    /// Builds the informer-wired [`Controller`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
        ns_informer: &SharedIndexInformer<NsObj>,
    ) -> Result<Controller<ObjectKey, Self>, ControllerError> {
        let ctrl = Controller::new(self, config)?;
        ctrl.watch_informer_keys(ns_informer);
        Ok(ctrl)
    }

    /// Upstream `deleteCollection` fallback for a resource whose `LIST`
    /// answered `405`: the content cannot be enumerated, so it is removed
    /// with one collection `DELETE` (`405` there too ⇒ the resource supports
    /// neither verb and holds nothing this controller could ever delete).
    /// The response is recorded as remaining content
    /// ([`record_collection_remaining`]), so the namespace is only
    /// finalized once a collection `DELETE` returns an empty list.
    async fn delete_unlistable(
        &self,
        info: &ResourceInfo,
        ns: &str,
        report: &mut DeletionReport,
    ) -> DeletePass {
        let collection = CollectionRef::namespaced(info.gvr.clone(), ns);
        let opts = DeleteCollectionOptions {
            delete: DeleteOptions {
                propagation_policy: Some(self.propagation.clone()),
                ..DeleteOptions::default()
            },
            ..DeleteCollectionOptions::default()
        };
        match self
            .ctx
            .sink
            .delete_collection(&self.ctx.request, &collection, &opts)
            .await
        {
            Ok(result) => {
                record_collection_remaining(info, &result, report);
                DeletePass::CollectionDeleted
            }
            Err(e) if is_not_found(&e) => DeletePass::NotServed,
            Err(e)
                if e.client_error()
                    .is_some_and(rk_client_api::ClientError::is_method_not_allowed) =>
            {
                DeletePass::Unsupported
            }
            Err(e) => {
                report.content_errors.push(format!(
                    "{}: collection delete failed: {}",
                    group_resource(info),
                    e.message()
                ));
                DeletePass::Failed
            }
        }
    }

    /// Lists EVERY page of `info` in `ns`, following `metadata.continue`
    /// until the server reports no more pages (upstream reflector-style
    /// paging, [`CONTENT_PAGE_SIZE`] items per page). A `410 Expired`
    /// continuation restarts from page 1 (at most
    /// [`MAX_EXPIRED_RESTARTS`] times); a listing that does not terminate
    /// within [`MAX_CONTENT_PAGES`] pages is reported as
    /// [`ContentListError::Truncated`] — never as complete.
    ///
    /// Every page must belong to ONE snapshot ([`consistent_page`]): a
    /// paginated listing whose page 1 has no `resourceVersion`, or whose
    /// later page reports another one, restarts from page 1 (at most
    /// [`MAX_INCONSISTENT_RESTARTS`] times) and then fails as
    /// [`ContentListError::Inconsistent`] — mixed-revision pages are never
    /// accepted as the namespace's content. Any other error on a
    /// continuation page (even `404` / `405`) is
    /// [`ContentListError::Continuation`]: never "resource unserved".
    async fn list_all(
        &self,
        info: &ResourceInfo,
        ns: &str,
    ) -> Result<Vec<RawObject>, ContentListError> {
        let collection = CollectionRef::namespaced(info.gvr.clone(), ns);
        let mut expired_restarts = 0usize;
        let mut inconsistent_restarts = 0usize;
        'restart: loop {
            let mut items = Vec::new();
            let mut cont = String::new();
            let mut first_rv: Option<String> = None;
            for _ in 0..MAX_CONTENT_PAGES {
                let opts = ListOptions {
                    limit: CONTENT_PAGE_SIZE,
                    continue_: cont.clone(),
                    ..ListOptions::default()
                };
                let page = match self
                    .ctx
                    .client
                    .list_metadata(&self.ctx.request, &collection, &opts)
                    .await
                {
                    Ok(p) => p,
                    Err(e) if !cont.is_empty() && e.is_gone() => {
                        expired_restarts += 1;
                        if expired_restarts > MAX_EXPIRED_RESTARTS {
                            return Err(ContentListError::Continuation(e));
                        }
                        continue 'restart;
                    }
                    Err(e) if !cont.is_empty() => return Err(ContentListError::Continuation(e)),
                    Err(e) => return Err(ContentListError::Client(e)),
                };
                let has_more = !page.metadata.continue_.is_empty();
                if let Err(e) = consistent_page(
                    first_rv.as_deref(),
                    &page.metadata.resource_version,
                    has_more,
                ) {
                    inconsistent_restarts += 1;
                    if inconsistent_restarts > MAX_INCONSISTENT_RESTARTS {
                        return Err(e);
                    }
                    continue 'restart;
                }
                if first_rv.is_none() {
                    first_rv = Some(page.metadata.resource_version);
                }
                items.extend(page.items);
                if !has_more {
                    return Ok(items);
                }
                cont = page.metadata.continue_;
            }
            return Err(ContentListError::Truncated);
        }
    }

    async fn delete_resource(
        &self,
        info: &ResourceInfo,
        ns: &str,
        report: &mut DeletionReport,
    ) -> DeletePass {
        let items = match self.list_all(info, ns).await {
            Ok(items) => items,
            Err(ContentListError::Client(e)) if e.is_not_found() => return DeletePass::NotServed,
            Err(ContentListError::Client(e)) if e.is_method_not_allowed() => {
                return self.delete_unlistable(info, ns, report).await;
            }
            Err(e) => {
                report
                    .content_errors
                    .push(format!("{}: {e}", group_resource(info)));
                return DeletePass::Failed;
            }
        };
        let opts_base = DeleteOptions {
            propagation_policy: Some(self.propagation.clone()),
            ..DeleteOptions::default()
        };
        let mut to_delete = Vec::new();
        for raw in &items {
            let meta = match decode_object_meta(&raw.body) {
                Ok(m) => m,
                Err(e) => {
                    report
                        .content_errors
                        .push(format!("{}: {e}", group_resource(info)));
                    continue;
                }
            };
            if meta.deletion_timestamp.is_some() {
                continue;
            }
            to_delete.push(meta);
        }
        if !to_delete.is_empty() {
            const MAX_ITEM_DELETES: usize = 16;
            let mut errs: Vec<(usize, String)> = Vec::new();
            let gr = group_resource(info);
            crate::replicaset::run_bounded(
                to_delete.into_iter().enumerate().map(|(idx, meta)| {
                    let mut opts = opts_base.clone();
                    opts.preconditions = Some(Box::new(Preconditions {
                        uid: Some(meta.uid),
                        resource_version: None,
                    }));
                    let name = meta.name;
                    let target = ObjectRef::namespaced(info.gvr.clone(), ns, name.clone());
                    let gr = gr.clone();
                    async move {
                        let res = self
                            .ctx
                            .sink
                            .delete(&self.ctx.request, &target, &opts)
                            .await;
                        (idx, name, gr, res)
                    }
                }),
                MAX_ITEM_DELETES,
                |(idx, name, gr, res)| match res {
                    Ok(_) => {}
                    Err(e) if is_not_found(&e) || is_conflict(&e) => {}
                    Err(e) => errs.push((idx, format!("{gr} {ns}/{name}: {}", e.message()))),
                },
            )
            .await;
            errs.sort_unstable_by_key(|(idx, _)| *idx);
            report
                .content_errors
                .extend(errs.into_iter().map(|(_, msg)| msg));
        }
        DeletePass::Listed
    }

    /// Re-lists `info` in `ns` to count what remains (upstream
    /// `deleteAllContentForGroupVersionResource` verification pass).
    ///
    /// Fails closed: any LIST error other than "resource not served"
    /// (`NotFound` on the FIRST page — a continuation page's `404` is a
    /// listing failure) is recorded as a content error, so the namespace is NEVER
    /// declared empty (and the `kubernetes` finalizer is never removed) while
    /// children may still exist. A resource removed with a collection
    /// `DELETE` is verified by that delete's own response (already in the
    /// report) and is not re-listed; a `405 MethodNotAllowed` otherwise only
    /// counts as "nothing remaining" when the resource supports neither verb.
    async fn estimate_remaining(
        &self,
        info: &ResourceInfo,
        ns: &str,
        pass: DeletePass,
        report: &mut DeletionReport,
    ) {
        if pass == DeletePass::CollectionDeleted {
            return;
        }
        let items = match self.list_all(info, ns).await {
            Ok(items) => items,
            Err(ContentListError::Client(e)) if e.is_not_found() => return,
            Err(ContentListError::Client(e)) if e.is_method_not_allowed() => {
                match pass {
                    DeletePass::Unsupported | DeletePass::NotServed | DeletePass::Failed => {}
                    DeletePass::Listed | DeletePass::CollectionDeleted => {
                        report.content_errors.push(format!(
                            "{}: unable to verify remaining content: {e}",
                            group_resource(info)
                        ));
                    }
                }
                return;
            }
            Err(e) => {
                report.content_errors.push(format!(
                    "{}: unable to verify remaining content: {e}",
                    group_resource(info)
                ));
                return;
            }
        };
        record_remaining(info, &items, report);
    }

    /// Upstream `deleteAllContent` (v1.37 `namespaced_resources_deleter.go`):
    ///
    /// 1. Pods are deleted (and verified) FIRST. While any Pod remains (e.g.
    ///    still inside its termination grace period) — or the Pod pass could
    ///    not be verified — the pass returns early WITHOUT deleting Services,
    ///    Secrets, ConfigMaps, or any other resource, so terminating Pods
    ///    never lose the objects they depend on.
    /// 2. Only then is every other namespaced resource deleted and verified.
    pub async fn delete_all_content(&self, ns: &str) -> DeletionReport {
        // Upstream discovers the namespaced resources anew on every pass
        // (`discoverResourcesFn`): a kind served since the last pass (a
        // freshly established CRD, a group this manager was not seeded
        // with) must be emptied too, and an unreadable inventory is a
        // discovery failure that holds finalization. The failure itself is
        // read back through `discovery_error()` below.
        let _refreshed = self.registry.refresh().await;
        let mut report = DeletionReport {
            discovery_error: self.registry.discovery_error(),
            ..DeletionReport::default()
        };
        let (pods, rest): (Vec<ResourceInfo>, Vec<ResourceInfo>) =
            self.registry.namespaced().into_iter().partition(is_pods);
        for info in &pods {
            let pass = self.delete_resource(info, ns, &mut report).await;
            self.estimate_remaining(info, ns, pass, &mut report).await;
        }
        if !report.remaining_resources.is_empty() || !report.content_errors.is_empty() {
            return report;
        }
        const MAX_RESOURCE_PASSES: usize = 8;
        let mut delete_results: Vec<(usize, DeletePass, DeletionReport)> =
            Vec::with_capacity(rest.len());
        crate::replicaset::run_bounded(
            rest.iter().enumerate().map(|(idx, info)| async move {
                let mut sub = DeletionReport::default();
                let pass = self.delete_resource(info, ns, &mut sub).await;
                (idx, pass, sub)
            }),
            MAX_RESOURCE_PASSES,
            |res| delete_results.push(res),
        )
        .await;
        delete_results.sort_unstable_by_key(|(idx, _, _)| *idx);
        let mut passes = Vec::with_capacity(rest.len());
        for (_, pass, sub) in delete_results {
            passes.push(pass);
            report.merge(sub);
        }

        let mut estimate_results: Vec<(usize, DeletionReport)> = Vec::with_capacity(rest.len());
        crate::replicaset::run_bounded(
            rest.iter()
                .zip(passes)
                .enumerate()
                .map(|(idx, (info, pass))| async move {
                    let mut sub = DeletionReport::default();
                    self.estimate_remaining(info, ns, pass, &mut sub).await;
                    (idx, sub)
                }),
            MAX_RESOURCE_PASSES,
            |res| estimate_results.push(res),
        )
        .await;
        estimate_results.sort_unstable_by_key(|(idx, _)| *idx);
        for (_, sub) in estimate_results {
            report.merge(sub);
        }
        report
    }

    async fn write_status(
        &self,
        ns: &Namespace,
        status: NamespaceStatus,
    ) -> Result<Namespace, ControllerError> {
        if ns.status == status {
            return Ok(ns.clone());
        }
        let bytes =
            crate::patch::status_diff_patch_bytes(&ns.metadata, &ns.status, &status, None)?;
        let patched = crate::patch::send_status_patch::<S, Namespace>(
            &self.ctx.sink,
            &self.ctx.request,
            &ns.metadata,
            bytes,
            || {
                let mut updated = ns.clone();
                updated.status = status;
                Kube::new(updated)
            },
        )
        .await?;
        Ok(patched.into_inner())
    }

    async fn finalize(&self, ns: &Namespace) -> Result<(), ControllerError> {
        if !ns.spec.finalizers.iter().any(|f| f == FINALIZER_KUBERNETES) {
            return Ok(());
        }
        let mut updated = ns.clone();
        updated
            .spec
            .finalizers
            .retain(|f| f != FINALIZER_KUBERNETES);
        let obj = Kube::new(updated);
        let body = obj
            .encode(self.ctx.sink.preferred_format())
            .map_err(client_err)?;
        let target = ObjectRef::new(
            NsObj::gvr(),
            NamespaceScope::Cluster,
            ns.metadata.name.clone(),
        );
        match self
            .ctx
            .sink
            .update_subresource(
                &self.ctx.request,
                &target,
                &Subresource::Finalize,
                body,
                &UpdateOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn sync(&self, key: &ObjectKey) -> Result<ReconcileAction, ControllerError> {
        let Some(cached) = self.ns_lister.get_cluster(key.name()) else {
            return Ok(ReconcileAction::Done);
        };
        if cached.metadata.deletion_timestamp.is_none() {
            return Ok(ReconcileAction::Done);
        }
        // Quorum read: never act on a stale cache entry.
        let live: NsObj = match self
            .ctx
            .client
            .get_typed(
                &self.ctx.request,
                NamespaceScope::Cluster,
                key.name(),
                &GetOptions::default(),
            )
            .await
        {
            Ok(n) => n,
            Err(e) if e.is_not_found() => return Ok(ReconcileAction::Done),
            Err(e) => return Err(client_err(e)),
        };
        let mut ns = live.into_inner();
        if ns.metadata.deletion_timestamp.is_none() || ns.metadata.uid != cached.metadata.uid {
            return Ok(ReconcileAction::Done);
        }
        if ns.status.phase != PHASE_TERMINATING {
            let mut status = ns.status.clone();
            PHASE_TERMINATING.clone_into(&mut status.phase);
            ns = self.write_status(&ns, status).await?;
        }
        if !ns.spec.finalizers.iter().any(|f| f == FINALIZER_KUBERNETES) {
            return Ok(ReconcileAction::Done);
        }
        let report = self.delete_all_content(&ns.metadata.name).await;
        let mut status = ns.status.clone();
        merge_conditions(&mut status, deletion_conditions(&report, self.ctx.now()));
        let ns = match self.write_status(&ns, status).await {
            Ok(n) => n,
            Err(e) if is_conflict(&e) => return Ok(ReconcileAction::RequeueAfter(self.requeue)),
            Err(e) if is_not_found(&e) => return Ok(ReconcileAction::Done),
            Err(e) => return Err(e),
        };
        // Fail closed: discovery/content errors (including failed verification
        // LISTs) keep `kubernetes` in place; the conditions above record why and
        // the namespace is retried on a bounded delay.
        if !report.content_gone() {
            return Ok(ReconcileAction::RequeueAfter(self.requeue));
        }
        match self.finalize(&ns).await {
            Ok(()) => Ok(ReconcileAction::Done),
            Err(e) if is_conflict(&e) => Ok(ReconcileAction::Requeue),
            Err(e) => Err(e),
        }
    }
}

impl<C, S> Reconciler<ObjectKey> for NamespaceController<C, S>
where
    C: RkClient + Clone + 'static,
    S: DeleteCollectionSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: ObjectKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        self.sync(&key).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions_reflect_report() {
        let now = Time::from_unix_seconds(10);
        let ok = deletion_conditions(&DeletionReport::default(), now);
        assert_eq!(ok.len(), 5);
        assert!(ok.iter().all(|c| c.status == "False"), "{ok:?}");
        let mut report = DeletionReport::default();
        report.remaining_resources.insert("pods".to_owned(), 2);
        report
            .remaining_finalizers
            .insert("example.com/x".to_owned(), 1);
        let c = deletion_conditions(&report, now);
        let remaining = c.iter().find(|c| c.type_ == cond::CONTENT_REMAINING);
        assert!(remaining.is_some_and(|c| c.status == "True"
            && c.message == "Some resources are remaining: pods. has 2 resource instances"));
        let fins = c.iter().find(|c| c.type_ == cond::FINALIZERS_REMAINING);
        assert!(fins.is_some_and(|c| c.message.ends_with("example.com/x in 1 resource instances")));
        assert!(!report.content_gone());
    }

    /// CD7: upstream's `"%s.%s has %d resource instances"` (Resource,
    /// Group): core resources keep the trailing `.`, entries are sorted
    /// and zero counts dropped.
    #[test]
    fn content_remaining_message_matches_upstream() {
        let now = Time::from_unix_seconds(10);
        let mut report = DeletionReport::default();
        report.remaining_resources.insert("pods".to_owned(), 2);
        report
            .remaining_resources
            .insert("configmaps".to_owned(), 1);
        report
            .remaining_resources
            .insert("deployments.apps".to_owned(), 3);
        report
            .remaining_resources
            .insert("sinks.example.com".to_owned(), 0);
        let c = deletion_conditions(&report, now);
        let remaining = c
            .iter()
            .find(|c| c.type_ == cond::CONTENT_REMAINING)
            .unwrap();
        assert_eq!(
            remaining.message,
            "Some resources are remaining: configmaps. has 1 resource instances, \
             deployments.apps has 3 resource instances, pods. has 2 resource instances"
        );
    }

    #[test]
    fn merge_preserves_transition_time_when_unchanged() {
        let mut status = NamespaceStatus::default();
        merge_conditions(
            &mut status,
            deletion_conditions(&DeletionReport::default(), Time::from_unix_seconds(1)),
        );
        merge_conditions(
            &mut status,
            deletion_conditions(&DeletionReport::default(), Time::from_unix_seconds(9)),
        );
        assert!(
            status
                .conditions
                .iter()
                .all(|c| c.last_transition_time == Time::from_unix_seconds(1))
        );
    }

    /// R3 P1-1: a collection `DELETE` response only proves the collection
    /// empty when it is an EMPTY list; every returned object (e.g. one still
    /// held by a finalizer) counts as remaining, and a bare `Status` proves
    /// nothing.
    #[test]
    fn r3_p1_1_collection_delete_response_is_the_verification() {
        use rk_api_meta::{ListMeta, ObjectMeta, PartialObjectMetadata, Status};
        use rk_client_api::{ContentFormat, ListResult};
        let info = ResourceInfo::new("example.com", "v1", "sinks", "Sink", true);
        let held = PartialObjectMetadata {
            metadata: ObjectMeta {
                name: "s1".to_owned(),
                uid: "u1".to_owned(),
                finalizers: vec!["example.com/hold".to_owned()],
                deletion_timestamp: Some(Time::from_unix_seconds(5)),
                ..ObjectMeta::default()
            },
            ..PartialObjectMetadata::default()
        };
        let body = crate::resource::encode_message(&held, ContentFormat::Json);
        let Ok(body) = body else {
            panic!("encode failed");
        };
        let list = |items: Vec<RawObject>| {
            DeleteCollectionResult::List(ListResult::new(ListMeta::default(), items))
        };

        let mut report = DeletionReport::default();
        record_collection_remaining(&info, &list(vec![RawObject::from_body(body)]), &mut report);
        assert_eq!(
            report.remaining_resources.get("sinks.example.com"),
            Some(&1)
        );
        assert_eq!(
            report.remaining_finalizers.get("example.com/hold"),
            Some(&1)
        );
        assert!(
            !report.content_gone(),
            "a terminating Sink must block finalization"
        );

        let mut report = DeletionReport::default();
        record_collection_remaining(&info, &list(Vec::new()), &mut report);
        assert!(
            report.content_gone(),
            "an empty list proves nothing remains"
        );

        let mut report = DeletionReport::default();
        let status = DeleteCollectionResult::status(Status::default());
        record_collection_remaining(&info, &status, &mut report);
        assert!(
            !report.content_gone(),
            "a Status proves nothing: fail closed"
        );
    }

    /// R6 P1-5: a paginated listing needs page 1 to carry a
    /// `resourceVersion` and every continuation page to report EXACTLY it.
    #[test]
    fn r6_p1_5_paginated_pages_must_share_one_resource_version() {
        assert!(consistent_page(None, "", false).is_ok(), "single page");
        assert!(consistent_page(None, "20", true).is_ok());
        assert!(matches!(
            consistent_page(None, "", true),
            Err(ContentListError::Inconsistent(..))
        ));
        assert!(consistent_page(Some("20"), "20", false).is_ok());
        assert!(matches!(
            consistent_page(Some("20"), "10", false),
            Err(ContentListError::Inconsistent(..))
        ));
        assert!(matches!(
            consistent_page(Some("20"), "", true),
            Err(ContentListError::Inconsistent(..))
        ));
    }

    /// R4 P1-1: an EMPTY collection-delete page that still carries a
    /// `metadata.continue` token proves nothing about later pages.
    #[test]
    fn r4_p1_1_empty_page_with_continue_is_not_proven_empty() {
        use rk_client_api::ListResult;
        let info = ResourceInfo::new("example.com", "v1", "sinks", "Sink", true);
        let page = |cont: &str, remaining: Option<i64>| {
            DeleteCollectionResult::List(ListResult::new(
                ListMeta {
                    continue_: cont.to_owned(),
                    remaining_item_count: remaining,
                    ..ListMeta::default()
                },
                Vec::new(),
            ))
        };
        let mut report = DeletionReport::default();
        record_collection_remaining(&info, &page("next", None), &mut report);
        assert_eq!(
            report.remaining_resources.get("sinks.example.com"),
            Some(&1)
        );
        assert!(!report.content_gone(), "a continue token was discarded");
        let mut report = DeletionReport::default();
        record_collection_remaining(&info, &page("next", Some(4)), &mut report);
        assert_eq!(
            report.remaining_resources.get("sinks.example.com"),
            Some(&4)
        );
        let mut report = DeletionReport::default();
        record_collection_remaining(&info, &page("", None), &mut report);
        assert!(report.content_gone(), "no items and no continue: empty");
    }
}
