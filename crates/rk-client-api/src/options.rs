//! Kubernetes request options re-exported from [`rk_api_meta`] plus typed
//! watch/list/delete wrappers.

use core::fmt;
use core::str::FromStr;

pub use rk_api_meta::{
    CreateOptions, DeleteOptions, GetOptions, ListOptions, PatchOptions, Preconditions,
    UpdateOptions,
};

use crate::error::ClientError;

/// `metav1.ResourceVersionMatch` semantics for `list` and `watch` requests.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum ResourceVersionMatch {
    /// Return data at least as new as the requested `resourceVersion` (`NotOlderThan`).
    NotOlderThan,
    /// Return data at the exact requested `resourceVersion` (`Exact`).
    Exact,
}

const _: () = assert!(core::mem::size_of::<ResourceVersionMatch>() == 1);

impl ResourceVersionMatch {
    /// Canonical Kubernetes wire value.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotOlderThan => "NotOlderThan",
            Self::Exact => "Exact",
        }
    }

    /// Parses a Kubernetes `resourceVersionMatch` string.
    pub fn parse(raw: &str) -> Result<Self, ClientError> {
        match raw {
            "NotOlderThan" => Ok(Self::NotOlderThan),
            "Exact" => Ok(Self::Exact),
            other => Err(ClientError::invalid_argument(format!(
                "invalid resourceVersionMatch {other:?}"
            ))),
        }
    }
}

impl fmt::Display for ResourceVersionMatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ResourceVersionMatch {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// `metav1.DeletionPropagation` policy for [`DeleteOptions`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum DeletionPropagation {
    /// Leave dependents orphaned (`Orphan`).
    Orphan,
    /// Delete the object immediately and garbage-collect dependents asynchronously (`Background`).
    Background,
    /// Keep the object with `foregroundDeletion` finalizer until dependents are deleted (`Foreground`).
    Foreground,
}

const _: () = assert!(core::mem::size_of::<DeletionPropagation>() == 1);

impl DeletionPropagation {
    /// Canonical Kubernetes wire value.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Orphan => "Orphan",
            Self::Background => "Background",
            Self::Foreground => "Foreground",
        }
    }

    /// Parses a Kubernetes `propagationPolicy` string.
    pub fn parse(raw: &str) -> Result<Self, ClientError> {
        match raw {
            "Orphan" => Ok(Self::Orphan),
            "Background" => Ok(Self::Background),
            "Foreground" => Ok(Self::Foreground),
            other => Err(ClientError::invalid_argument(format!(
                "invalid deletion propagation policy {other:?}"
            ))),
        }
    }
}

impl fmt::Display for DeletionPropagation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeletionPropagation {
    type Err = ClientError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Typed watch request parameters (including KEP-3157 WatchList `sendInitialEvents`
/// and bookmark support), convertible to and from [`ListOptions`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WatchOptions {
    /// Label selector expression (e.g. `"app=web"`).
    pub label_selector: String,
    /// Field selector expression (e.g. `"spec.nodeName=node-1"`).
    pub field_selector: String,
    /// Starting `resourceVersion` (`""` for current or WatchList).
    pub resource_version: String,
    /// Optional `resourceVersionMatch` constraint.
    pub resource_version_match: Option<ResourceVersionMatch>,
    /// Optional server-side watch stream timeout in seconds.
    pub timeout_seconds: Option<i64>,
    /// Request periodic `BOOKMARK` progress events (`allowWatchBookmarks=true`).
    pub allow_watch_bookmarks: bool,
    /// Request KEP-3157 WatchList initial snapshot (`sendInitialEvents=true`).
    pub send_initial_events: Option<bool>,
    /// Optional shard selector expression.
    pub shard_selector: String,
}

impl WatchOptions {
    /// Constructs default watch options (`allow_watch_bookmarks = true`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            allow_watch_bookmarks: true,
            ..Self::default()
        }
    }

    /// Starts a watch strictly after `resource_version` with bookmarks enabled.
    #[must_use]
    pub fn from_resource_version(resource_version: impl Into<String>) -> Self {
        Self {
            resource_version: resource_version.into(),
            allow_watch_bookmarks: true,
            ..Self::default()
        }
    }

    /// Configures a KEP-3157 WatchList stream (`sendInitialEvents=true`,
    /// `allowWatchBookmarks=true`, `resourceVersionMatch=NotOlderThan`).
    #[must_use]
    pub fn watch_list() -> Self {
        Self {
            allow_watch_bookmarks: true,
            send_initial_events: Some(true),
            resource_version_match: Some(ResourceVersionMatch::NotOlderThan),
            ..Self::default()
        }
    }

    /// Sets `label_selector`.
    #[must_use]
    pub fn with_label_selector(mut self, selector: impl Into<String>) -> Self {
        self.label_selector = selector.into();
        self
    }

    /// Sets `field_selector`.
    #[must_use]
    pub fn with_field_selector(mut self, selector: impl Into<String>) -> Self {
        self.field_selector = selector.into();
        self
    }

    /// Sets `resource_version`.
    #[must_use]
    pub fn with_resource_version(mut self, rv: impl Into<String>) -> Self {
        self.resource_version = rv.into();
        self
    }

    /// Sets `resource_version_match`.
    #[must_use]
    pub fn with_resource_version_match(mut self, rv_match: ResourceVersionMatch) -> Self {
        self.resource_version_match = Some(rv_match);
        self
    }

    /// Sets `timeout_seconds`.
    #[must_use]
    pub fn with_timeout_seconds(mut self, seconds: i64) -> Self {
        self.timeout_seconds = Some(seconds);
        self
    }

    /// Enables or disables `allowWatchBookmarks`.
    #[must_use]
    pub fn with_bookmarks(mut self, allow: bool) -> Self {
        self.allow_watch_bookmarks = allow;
        self
    }

    /// Sets `sendInitialEvents`.
    #[must_use]
    pub fn with_send_initial_events(mut self, send: bool) -> Self {
        self.send_initial_events = Some(send);
        self
    }

    /// Validates watch parameters against upstream
    /// `k8s.io/apimachinery/pkg/apis/meta/internalversion/validation/validation.go`:
    /// * `timeout_seconds` must not be negative (`< 0`);
    /// * [`ResourceVersionMatch::Exact`] is never valid for watch requests;
    /// * whenever `send_initial_events.is_some()` (both `Some(true)` and `Some(false)`),
    ///   `resource_version_match` MUST be `Some(ResourceVersionMatch::NotOlderThan)`;
    /// * when `send_initial_events.is_none()`, `resource_version_match` MUST be `None`.
    pub fn validate(&self) -> Result<(), ClientError> {
        if let Some(secs) = self.timeout_seconds {
            if secs < 0 {
                return Err(ClientError::invalid_argument(format!(
                    "watch timeout_seconds must be non-negative, got {secs}"
                )));
            }
        }
        if self.resource_version_match == Some(ResourceVersionMatch::Exact) {
            return Err(ClientError::invalid_argument(
                "resourceVersionMatch=Exact is not valid for watch requests",
            ));
        }
        if self.send_initial_events.is_some() {
            if self.resource_version_match != Some(ResourceVersionMatch::NotOlderThan) {
                return Err(ClientError::invalid_argument(
                    "sendInitialEvents requires resourceVersionMatch=NotOlderThan",
                ));
            }
        } else if self.resource_version_match.is_some() {
            return Err(ClientError::invalid_argument(
                "resourceVersionMatch on watch requires sendInitialEvents to be set",
            ));
        }
        Ok(())
    }

    /// Converts into an upstream [`ListOptions`] with `watch = true`.
    #[must_use]
    pub fn to_list_options(&self) -> ListOptions {
        ListOptions {
            label_selector: self.label_selector.clone(),
            field_selector: self.field_selector.clone(),
            watch: true,
            allow_watch_bookmarks: self.allow_watch_bookmarks,
            resource_version: self.resource_version.clone(),
            resource_version_match: self
                .resource_version_match
                .map_or_else(String::new, |m| m.as_str().to_owned()),
            timeout_seconds: self.timeout_seconds,
            send_initial_events: self.send_initial_events,
            shard_selector: self.shard_selector.clone(),
            ..ListOptions::default()
        }
    }

    /// Parses [`WatchOptions`] from a [`ListOptions`], requiring `opts.watch == true`
    /// and enforcing [`Self::validate`] (KEP-3157 & timeout checks).
    pub fn from_list_options(opts: &ListOptions) -> Result<Self, ClientError> {
        if !opts.watch {
            return Err(ClientError::invalid_argument(
                "ListOptions.watch must be true when converting to WatchOptions",
            ));
        }
        let resource_version_match = if opts.resource_version_match.is_empty() {
            None
        } else {
            Some(ResourceVersionMatch::parse(&opts.resource_version_match)?)
        };
        let parsed = Self {
            label_selector: opts.label_selector.clone(),
            field_selector: opts.field_selector.clone(),
            resource_version: opts.resource_version.clone(),
            resource_version_match,
            timeout_seconds: opts.timeout_seconds,
            allow_watch_bookmarks: opts.allow_watch_bookmarks,
            send_initial_events: opts.send_initial_events,
            shard_selector: opts.shard_selector.clone(),
        };
        parsed.validate()?;
        Ok(parsed)
    }
}

/// Combined options for `DELETE` on a collection (`delete_collection`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeleteCollectionOptions {
    /// Selector and scope options choosing which objects to delete.
    pub list: ListOptions,
    /// Grace period, propagation policy, preconditions, and `dryRun` options.
    pub delete: DeleteOptions,
}

impl DeleteCollectionOptions {
    /// Constructs [`DeleteCollectionOptions`] from list and delete options.
    #[must_use]
    pub fn new(list: ListOptions, delete: DeleteOptions) -> Self {
        Self { list, delete }
    }
}
