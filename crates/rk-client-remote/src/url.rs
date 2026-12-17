//! Exact Kubernetes REST API path and RFC 3986 query-string construction.

use core::fmt::Write as _;

use bytes::Bytes;
use rk_client_api::{
    ClientError, CollectionRef, CreateOptions, DeleteCollectionOptions, DeleteOptions, GetOptions,
    ListOptions, ObjectRef, PatchOptions, Subresource, UpdateOptions, WatchOptions,
};

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
#[inline]
const fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// RFC 3986 `pchar` subset safe inside a path segment without percent-encoding.
#[inline]
const fn is_path_segment_safe(b: u8) -> bool {
    is_unreserved(b)
        || matches!(
            b,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn push_percent_encoded(out: &mut String, input: &str, keep: fn(u8) -> bool) {
    for &b in input.as_bytes() {
        if keep(b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            out.push(char::from(HEX_UPPER.get(hi).copied().unwrap_or(b'0')));
            out.push(char::from(HEX_UPPER.get(lo).copied().unwrap_or(b'0')));
        }
    }
}

/// Percent-encodes a single URL path segment per RFC 3986.
pub fn encode_path_segment(segment: &str, out: &mut String) {
    push_percent_encoded(out, segment, is_path_segment_safe);
}

/// Percent-encodes a query parameter key or value per RFC 3986.
pub fn encode_query_component(value: &str, out: &mut String) {
    push_percent_encoded(out, value, is_unreserved);
}

/// Accumulates RFC 3986 percent-encoded query parameters onto a URL buffer.
pub(crate) struct QueryBuilder<'a> {
    out: &'a mut String,
    has_query: bool,
}

impl<'a> QueryBuilder<'a> {
    pub(crate) fn new(out: &'a mut String) -> Self {
        Self {
            out,
            has_query: false,
        }
    }

    pub(crate) fn push_str(&mut self, key: &str, val: &str) {
        if val.is_empty() {
            return;
        }
        self.push_pair(key, val);
    }

    pub(crate) fn push_pair(&mut self, key: &str, val: &str) {
        self.out.push(if self.has_query { '&' } else { '?' });
        self.has_query = true;
        encode_query_component(key, self.out);
        self.out.push('=');
        encode_query_component(val, self.out);
    }

    pub(crate) fn push_bool(&mut self, key: &str, val: bool) {
        self.push_pair(key, if val { "true" } else { "false" });
    }

    pub(crate) fn push_i64(&mut self, key: &str, val: i64) {
        self.out.push(if self.has_query { '&' } else { '?' });
        self.has_query = true;
        encode_query_component(key, self.out);
        self.out.push('=');
        #[allow(clippy::let_underscore_must_use)]
        let _ = write!(self.out, "{val}");
    }
}

fn append_validated_path(base_url: &str, raw_api_path: &str) -> String {
    let mut url = String::with_capacity(base_url.len() + raw_api_path.len() + 32);
    url.push_str(base_url);
    for seg in raw_api_path.split('/').skip(1) {
        url.push('/');
        encode_path_segment(seg, &mut url);
    }
    url
}

/// Parses the finished request URL into an [`http::Uri`] that shares the
/// URL's own buffer: `Uri::from_maybe_shared(Bytes)` runs the exact parser
/// `str::parse::<Uri>` uses (which first copies the string into a fresh
/// `Bytes`), so the URI and any parse error are identical, minus one URL
/// copy per request.
fn finish_uri(url: String) -> Result<http::Uri, ClientError> {
    let buf = Bytes::from(url);
    http::Uri::from_maybe_shared(buf.clone()).map_err(|e| {
        // `buf` came from a `String`, so it is always valid UTF-8.
        let url = core::str::from_utf8(&buf).unwrap_or_default();
        let safe = crate::config::sanitize_url_for_display(url);
        ClientError::invalid_argument(format!("invalid request URI {safe:?}: {e}"))
    })
}

/// Validates and builds a full request [`http::Uri`] for a read-only discovery
/// or well-known API path (e.g. `/api`, `/api/v1`, `/apis`, `/apis/apps/v1`).
pub(crate) fn build_raw_path_uri(base_url: &str, api_path: &str) -> Result<http::Uri, ClientError> {
    if !api_path.starts_with('/') {
        return Err(ClientError::invalid_argument(format!(
            "API path must start with '/': {api_path:?}"
        )));
    }
    for b in api_path.bytes() {
        if !b.is_ascii()
            || b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'\\' | b'?' | b'#' | b'%')
        {
            return Err(ClientError::invalid_argument(format!(
                "API path contains forbidden byte 0x{b:02x}"
            )));
        }
    }
    for seg in api_path.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ClientError::invalid_argument(format!(
                "API path contains invalid segment {seg:?}: {api_path:?}"
            )));
        }
    }
    let url = append_validated_path(base_url, api_path);
    finish_uri(url)
}

/// Builds a [`http::Uri`] for a validated raw API path with query pairs.
pub(crate) fn build_raw_path_query_uri(
    base_url: &str,
    api_path: &str,
    query: &[(&str, &str)],
) -> Result<http::Uri, ClientError> {
    if query.is_empty() {
        return build_raw_path_uri(base_url, api_path);
    }
    // Reuse the strict raw-path validation above before appending encoded query pairs.
    let _ = build_raw_path_uri(base_url, api_path)?;
    let mut url = append_validated_path(base_url, api_path);
    let mut q = QueryBuilder::new(&mut url);
    for (k, v) in query {
        q.push_pair(k, v);
    }
    finish_uri(url)
}

/// Builds the full request [`http::Uri`] for a `GET` single-object operation.
pub(crate) fn build_get_uri(
    base_url: &str,
    target: &ObjectRef,
    subresource: Option<&Subresource>,
    opts: &GetOptions,
) -> Result<http::Uri, ClientError> {
    let path = match subresource {
        Some(sub) => target.subresource_path(sub)?,
        None => target.api_path()?,
    };
    let mut url = append_validated_path(base_url, &path);
    let mut q = QueryBuilder::new(&mut url);
    q.push_str("resourceVersion", &opts.resource_version);
    finish_uri(url)
}

/// Appends [`ListOptions`] query parameters onto `q`.
fn append_list_query(q: &mut QueryBuilder<'_>, opts: &ListOptions) {
    q.push_str("labelSelector", &opts.label_selector);
    q.push_str("fieldSelector", &opts.field_selector);
    if opts.watch {
        q.push_bool("watch", true);
    }
    if opts.allow_watch_bookmarks {
        q.push_bool("allowWatchBookmarks", true);
    }
    q.push_str("resourceVersion", &opts.resource_version);
    q.push_str("resourceVersionMatch", &opts.resource_version_match);
    if let Some(timeout) = opts.timeout_seconds {
        q.push_i64("timeoutSeconds", timeout);
    }
    if opts.limit > 0 {
        q.push_i64("limit", opts.limit);
    }
    q.push_str("continue", &opts.continue_);
    if let Some(send_initial) = opts.send_initial_events {
        q.push_bool("sendInitialEvents", send_initial);
    }
    q.push_str("shardSelector", &opts.shard_selector);
}

/// Builds the full request [`http::Uri`] for a `LIST` collection operation.
pub(crate) fn build_list_uri(
    base_url: &str,
    collection: &CollectionRef,
    opts: &ListOptions,
) -> Result<http::Uri, ClientError> {
    let path = collection.api_path()?;
    let mut url = append_validated_path(base_url, &path);
    let mut q = QueryBuilder::new(&mut url);
    append_list_query(&mut q, opts);
    finish_uri(url)
}

/// Builds the full request [`http::Uri`] for a `WATCH` collection operation.
pub(crate) fn build_watch_uri(
    base_url: &str,
    collection: &CollectionRef,
    opts: &WatchOptions,
) -> Result<http::Uri, ClientError> {
    opts.validate()?;
    let path = collection.api_path()?;
    let mut url = append_validated_path(base_url, &path);
    let mut q = QueryBuilder::new(&mut url);
    q.push_bool("watch", true);
    q.push_str("labelSelector", &opts.label_selector);
    q.push_str("fieldSelector", &opts.field_selector);
    if opts.allow_watch_bookmarks {
        q.push_bool("allowWatchBookmarks", true);
    }
    q.push_str("resourceVersion", &opts.resource_version);
    if let Some(rv_match) = opts.resource_version_match {
        q.push_str("resourceVersionMatch", rv_match.as_str());
    }
    if let Some(timeout) = opts.timeout_seconds {
        q.push_i64("timeoutSeconds", timeout);
    }
    if let Some(send_initial) = opts.send_initial_events {
        q.push_bool("sendInitialEvents", send_initial);
    }
    q.push_str("shardSelector", &opts.shard_selector);
    finish_uri(url)
}

/// Builds the full request [`http::Uri`] for a `POST` create or create-subresource operation.
pub(crate) fn build_create_uri(
    base_url: &str,
    path: &str,
    opts: &CreateOptions,
) -> Result<http::Uri, ClientError> {
    let mut url = append_validated_path(base_url, path);
    let mut q = QueryBuilder::new(&mut url);
    for dry in &opts.dry_run {
        q.push_str("dryRun", dry);
    }
    q.push_str("fieldManager", &opts.field_manager);
    q.push_str("fieldValidation", &opts.field_validation);
    finish_uri(url)
}

/// Builds the full request [`http::Uri`] for a `PUT` update or update-subresource operation.
pub(crate) fn build_update_uri(
    base_url: &str,
    target: &ObjectRef,
    subresource: Option<&Subresource>,
    opts: &UpdateOptions,
) -> Result<http::Uri, ClientError> {
    let path = match subresource {
        Some(sub) => target.subresource_path(sub)?,
        None => target.api_path()?,
    };
    let mut url = append_validated_path(base_url, &path);
    let mut q = QueryBuilder::new(&mut url);
    for dry in &opts.dry_run {
        q.push_str("dryRun", dry);
    }
    q.push_str("fieldManager", &opts.field_manager);
    q.push_str("fieldValidation", &opts.field_validation);
    finish_uri(url)
}

/// Builds the full request [`http::Uri`] for a `PATCH` or patch-subresource operation.
pub(crate) fn build_patch_uri(
    base_url: &str,
    target: &ObjectRef,
    subresource: Option<&Subresource>,
    opts: &PatchOptions,
) -> Result<http::Uri, ClientError> {
    let path = match subresource {
        Some(sub) => target.subresource_path(sub)?,
        None => target.api_path()?,
    };
    let mut url = append_validated_path(base_url, &path);
    let mut q = QueryBuilder::new(&mut url);
    for dry in &opts.dry_run {
        q.push_str("dryRun", dry);
    }
    if let Some(force) = opts.force {
        q.push_bool("force", force);
    }
    q.push_str("fieldManager", &opts.field_manager);
    q.push_str("fieldValidation", &opts.field_validation);
    finish_uri(url)
}

fn append_delete_query(q: &mut QueryBuilder<'_>, opts: &DeleteOptions) {
    if let Some(grace) = opts.grace_period_seconds {
        q.push_i64("gracePeriodSeconds", grace);
    }
    if let Some(orphan) = opts.orphan_dependents {
        q.push_bool("orphanDependents", orphan);
    }
    if let Some(policy) = opts.propagation_policy.as_deref() {
        q.push_str("propagationPolicy", policy);
    }
    for dry in &opts.dry_run {
        q.push_str("dryRun", dry);
    }
    if let Some(ignore_err) = opts.ignore_store_read_error_with_cluster_breaking_potential {
        q.push_bool(
            "ignoreStoreReadErrorWithClusterBreakingPotential",
            ignore_err,
        );
    }
}

/// Builds the full request [`http::Uri`] for a `DELETE` single-object operation.
pub(crate) fn build_delete_uri(
    base_url: &str,
    target: &ObjectRef,
    opts: &DeleteOptions,
) -> Result<http::Uri, ClientError> {
    let path = target.api_path()?;
    let mut url = append_validated_path(base_url, &path);
    let mut q = QueryBuilder::new(&mut url);
    append_delete_query(&mut q, opts);
    finish_uri(url)
}

/// Builds the full request [`http::Uri`] for a `DELETE` collection operation.
pub(crate) fn build_delete_collection_uri(
    base_url: &str,
    collection: &CollectionRef,
    opts: &DeleteCollectionOptions,
) -> Result<http::Uri, ClientError> {
    let path = collection.api_path()?;
    let mut url = append_validated_path(base_url, &path);
    let mut q = QueryBuilder::new(&mut url);
    append_list_query(&mut q, &opts.list);
    append_delete_query(&mut q, &opts.delete);
    finish_uri(url)
}
