//! Adaptive, incremental paginated `LIST` shared by the read-only source and
//! the target client.
//!
//! * Pages are handed to the caller one at a time ([`Pager::next_page`]) so
//!   replay and orphan bookkeeping stream page-by-page instead of buffering
//!   every decoded object of a large collection in RAM.
//! * When a page fails with a response-too-large error (HTTP `413`, a server
//!   "too large" message, or the client `max_response_bytes` cap), the pager
//!   halves its page size (down to `limit=1`) and restarts from page 1 so the
//!   caller always observes ONE complete consistent snapshot; the first chunk
//!   after a restart carries [`PageChunk::restarted`] so callers discard any
//!   keys collected from the abandoned snapshot.

use rk_client_api::{GroupVersionResource, ListOptions};
use serde_json::Value;

use crate::engine::DEFAULT_LIST_PAGE_LIMIT;
use crate::error::MirrorError;
use crate::source::{DEFAULT_MAX_LIST_PAGES, ListPage, ReadOnlySource};
use crate::target::TargetClient;

/// Cluster endpoint a [`Pager`] lists from (static dispatch, no `dyn`).
#[derive(Copy, Clone, Debug)]
pub enum ListEndpoint<'a> {
    /// Strictly read-only source cluster.
    Source(&'a ReadOnlySource),
    /// Target RustKube cluster.
    Target(&'a TargetClient),
}

/// One page of decoded list items.
#[derive(Debug)]
pub struct PageChunk {
    /// Decoded JSON objects on this page.
    pub items: Vec<Value>,
    /// `true` when the pager restarted from page 1 (smaller page size) after
    /// earlier pages were already handed out: callers must discard keys
    /// collected from previous chunks before processing this one.
    pub restarted: bool,
}

/// Adaptive paginated lister (see module docs).
#[derive(Debug)]
pub struct Pager<'a> {
    endpoint: ListEndpoint<'a>,
    gvr: &'a GroupVersionResource,
    page_limit: i64,
    max_objects: usize,
    continue_token: String,
    resource_version: String,
    pages: usize,
    objects: usize,
    restarted: bool,
    done: bool,
}

impl<'a> Pager<'a> {
    /// Creates a pager for `gvr` starting at `page_limit` items per page
    /// (`<= 0` = unchunked) with a hard `max_objects` snapshot cap.
    #[must_use]
    pub fn new(
        endpoint: ListEndpoint<'a>,
        gvr: &'a GroupVersionResource,
        page_limit: i64,
        max_objects: usize,
    ) -> Self {
        Self {
            endpoint,
            gvr,
            page_limit,
            max_objects,
            continue_token: String::new(),
            resource_version: String::new(),
            pages: 0,
            objects: 0,
            restarted: false,
            done: false,
        }
    }

    /// Current (possibly halved) page size.
    #[must_use]
    pub const fn page_limit(&self) -> i64 {
        self.page_limit
    }

    /// Collection `resourceVersion` of the current snapshot's first page.
    #[must_use]
    pub fn resource_version(&self) -> &str {
        &self.resource_version
    }

    /// Consumes the pager returning the snapshot `resourceVersion`.
    #[must_use]
    pub fn into_resource_version(self) -> String {
        self.resource_version
    }

    fn page_cap(&self) -> usize {
        let per_page = usize::try_from(self.page_limit.max(1)).unwrap_or(usize::MAX);
        self.max_objects
            .div_ceil(per_page)
            .saturating_add(2)
            .max(DEFAULT_MAX_LIST_PAGES)
    }

    async fn fetch(&self, opts: &ListOptions) -> Result<ListPage, MirrorError> {
        match self.endpoint {
            ListEndpoint::Source(s) => Box::pin(s.list_page_json(self.gvr, opts)).await,
            ListEndpoint::Target(t) => Box::pin(t.list_page_json(self.gvr, opts)).await,
        }
    }

    /// Fetches the next page (`Ok(None)` after the last page).
    pub async fn next_page(&mut self) -> Result<Option<PageChunk>, MirrorError> {
        loop {
            if self.done {
                return Ok(None);
            }
            if self.pages >= self.page_cap() {
                return Err(MirrorError::codec(format!(
                    "list for {} exceeded page cap ({})",
                    self.gvr,
                    self.page_cap()
                )));
            }
            let opts = ListOptions {
                limit: self.page_limit.max(0),
                continue_: self.continue_token.clone(),
                ..ListOptions::default()
            };
            let page = match self.fetch(&opts).await {
                Ok(page) => page,
                Err(err) if err.is_response_too_large() => {
                    self.shrink_and_restart(err)?;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if self.pages == 0 {
                self.resource_version = page.resource_version;
            }
            self.pages += 1;
            self.objects = self.objects.saturating_add(page.items.len());
            if self.objects > self.max_objects {
                return Err(MirrorError::codec(format!(
                    "list for {} exceeded max_objects cap ({})",
                    self.gvr, self.max_objects
                )));
            }
            if page.continue_token.is_empty() {
                self.done = true;
            } else {
                self.continue_token = page.continue_token;
            }
            let restarted = core::mem::take(&mut self.restarted);
            return Ok(Some(PageChunk {
                items: page.items,
                restarted,
            }));
        }
    }

    fn shrink_and_restart(&mut self, err: MirrorError) -> Result<(), MirrorError> {
        if self.page_limit == 1 {
            return Err(err);
        }
        self.page_limit = if self.page_limit <= 0 {
            DEFAULT_LIST_PAGE_LIMIT
        } else {
            (self.page_limit / 2).max(1)
        };
        self.restarted = self.restarted || self.pages > 0;
        self.continue_token.clear();
        self.resource_version.clear();
        self.pages = 0;
        self.objects = 0;
        Ok(())
    }

    /// Drains every page into one buffered snapshot (for small collections
    /// such as CRDs and for the verifier).
    pub async fn collect_all(mut self) -> Result<(String, Vec<Value>), MirrorError> {
        let mut items = Vec::new();
        while let Some(chunk) = self.next_page().await? {
            if chunk.restarted {
                items.clear();
            }
            items.extend(chunk.items);
        }
        Ok((self.resource_version, items))
    }
}
