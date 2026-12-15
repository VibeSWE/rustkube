//! Streaming Kubernetes Watch decoder (`RemoteWatch`) supporting both
//! `application/vnd.kubernetes.protobuf;stream=watch` and
//! `application/json;stream=watch`, KEP-3157 WatchList bookmarks, and
//! transparent `410 Gone` relist-and-resume helpers.

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;
use std::collections::BTreeSet;

use bytes::{Buf as _, Bytes};
use http_body::Body as _;
use hyper::body::Incoming;
use rk_api_meta::ListMeta;
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, EncodedBody, ListOptions,
    ListResult, RawObject, RequestContext, RkClient, WatchOptions, WatchStream,
};
use rk_wire::{
    EventType, JsonWatchDecoder, ProtoWatchDecoder, WatchFrame, parse_json_frame_slice,
    parse_proto_frame_slice,
};
use tokio::time::{Instant, Sleep};

use crate::codec::{
    DECOMPRESS_CHUNK_BYTES, ResponseEncoding, StreamDecompressor, decode_bookmark_metadata,
    extract_object_rv,
};

/// Default maximum total items collected across all pages of [`relist_and_watch`].
pub const DEFAULT_MAX_RELIST_ITEMS: usize = 1_000_000;
/// Default maximum number of continuation pages fetched by [`relist_and_watch`].
pub const DEFAULT_MAX_RELIST_PAGES: usize = 10_000;

/// Wire-format watch frame decoder backing [`RemoteWatch`].
#[derive(Debug)]
enum WatchDecoder {
    Json(JsonWatchDecoder),
    Proto(ProtoWatchDecoder),
}

impl WatchDecoder {
    fn new(format: ContentFormat, max_frame: usize) -> Result<Self, ClientError> {
        match format {
            ContentFormat::Json => Ok(Self::Json(JsonWatchDecoder::new(max_frame))),
            ContentFormat::Protobuf => Ok(Self::Proto(ProtoWatchDecoder::new(max_frame))),
            ContentFormat::Cbor => Err(ClientError::codec(
                "CBOR watch streaming is not supported by rk-client-remote",
            )),
        }
    }

    fn format(&self) -> ContentFormat {
        match self {
            Self::Json(_) => ContentFormat::Json,
            Self::Proto(_) => ContentFormat::Protobuf,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        match self {
            Self::Json(d) => d.push(chunk),
            Self::Proto(d) => d.push(chunk),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Json(d) => d.is_empty(),
            Self::Proto(d) => d.is_empty(),
        }
    }

    fn next_frame(&mut self) -> Result<Option<WatchFrame<'_>>, rk_wire::WireError> {
        match self {
            Self::Json(d) => d.next_frame(),
            Self::Proto(d) => d.next_frame(),
        }
    }
}

struct WatchDecompressState {
    decompressor: StreamDecompressor,
    pending_in: Bytes,
    pending_pos: usize,
    scratch: Vec<u8>,
    may_have_more_out: bool,
    eof_checked: bool,
}

impl WatchDecompressState {
    fn new(decompressor: StreamDecompressor) -> Self {
        Self {
            decompressor,
            pending_in: Bytes::new(),
            pending_pos: 0,
            scratch: vec![0_u8; DECOMPRESS_CHUNK_BYTES],
            may_have_more_out: false,
            eof_checked: false,
        }
    }

    fn has_pending_work(&self) -> bool {
        self.pending_pos < self.pending_in.len() || self.may_have_more_out
    }

    /// Runs one bounded 16 KiB decompression step and feeds output to `decoder`.
    /// Returns `Ok(true)` if decompressed bytes were pushed to `decoder`.
    fn step_into(&mut self, decoder: &mut WatchDecoder) -> Result<bool, ClientError> {
        let slice = self.pending_in.get(self.pending_pos..).unwrap_or_default();
        let had_input = !slice.is_empty();
        let (consumed, produced, more_out) = self.decompressor.step(slice, &mut self.scratch)?;
        self.pending_pos += consumed;
        self.may_have_more_out = more_out;
        if self.pending_pos >= self.pending_in.len() {
            self.pending_in = Bytes::new();
            self.pending_pos = 0;
        }
        if produced > 0 {
            if let Some(written) = self.scratch.get(..produced) {
                decoder.push(written);
            }
            return Ok(true);
        }
        if consumed == 0 && had_input {
            return Err(ClientError::codec(
                "compressed watch stream made no progress",
            ));
        }
        Ok(false)
    }

    /// Drains any final bytes at HTTP EOF and validates compressed stream integrity.
    /// Returns `Ok(true)` if bytes were pushed to `decoder` (caller should re-poll frames).
    fn finish_into(&mut self, decoder: &mut WatchDecoder) -> Result<bool, ClientError> {
        let produced = self.decompressor.finish(&mut self.scratch)?;
        if produced > 0 {
            if let Some(written) = self.scratch.get(..produced) {
                decoder.push(written);
            }
            return Ok(true);
        }
        self.eof_checked = true;
        Ok(false)
    }
}

/// Streaming Kubernetes watch returned by [`crate::RemoteClient::watch`].
///
/// Incrementally decodes either length-delimited `k8s\0` Protobuf watch frames
/// (`application/vnd.kubernetes.protobuf;stream=watch`) via
/// [`rk_wire::ProtoWatchDecoder`] or JSON frames
/// (`application/json;stream=watch` / `application/json`) via
/// [`rk_wire::JsonWatchDecoder`], transparently decompressing streaming
/// `Content-Encoding: zstd` and `gzip` bodies chunk-by-chunk, preserving
/// `ADDED`, `MODIFIED`, `DELETED`, `BOOKMARK` (including KEP-3157
/// `k8s.io/initial-events-end: "true"`), and `ERROR` (`meta/v1.Status`, e.g.
/// `410 Expired`).
pub struct RemoteWatch {
    body: Incoming,
    decoder: Box<WatchDecoder>,
    decompressor: Option<Box<WatchDecompressState>>,
    /// Uncompressed hyper chunk being parsed zero-copy via `Bytes::slice_ref`
    /// whenever `decoder.is_empty()`, eliminating the `decoder.push` +
    /// `Bytes::copy_from_slice` double copy on complete frames.
    pending_raw: Bytes,
    max_frame_bytes: usize,
    idle_timeout: Option<Duration>,
    idle_sleep: Option<Pin<Box<Sleep>>>,
    stream_eof: bool,
    finished: bool,
}

impl fmt::Debug for RemoteWatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteWatch")
            .field("format", &self.decoder.format())
            .field("compressed", &self.decompressor.is_some())
            .field("idle_timeout", &self.idle_timeout)
            .field("stream_eof", &self.stream_eof)
            .field("finished", &self.finished)
            .finish()
    }
}

impl RemoteWatch {
    pub(crate) fn new(
        body: Incoming,
        format: ContentFormat,
        encoding: ResponseEncoding,
        max_frame_bytes: usize,
        idle_timeout: Option<Duration>,
    ) -> Result<Self, ClientError> {
        let decoder = WatchDecoder::new(format, max_frame_bytes)?;
        let decompressor =
            StreamDecompressor::new(encoding)?.map(|d| Box::new(WatchDecompressState::new(d)));
        let idle_sleep = idle_timeout.map(|d| Box::pin(tokio::time::sleep(d)));
        Ok(Self {
            body,
            decoder: Box::new(decoder),
            decompressor,
            pending_raw: Bytes::new(),
            max_frame_bytes,
            idle_timeout,
            idle_sleep,
            stream_eof: false,
            finished: false,
        })
    }

    /// Wire format negotiated for this watch stream.
    #[inline]
    #[must_use]
    pub fn format(&self) -> ContentFormat {
        self.decoder.format()
    }

    fn reset_idle_timer(&mut self) {
        if let (Some(dur), Some(sleep)) = (self.idle_timeout, self.idle_sleep.as_mut()) {
            sleep.as_mut().reset(Instant::now() + dur);
        }
    }

    fn decompressor_drained(&self) -> bool {
        self.decompressor
            .as_ref()
            .is_none_or(|d| !d.has_pending_work() && d.eof_checked)
    }

    fn poll_pending_raw(&mut self) -> Option<Result<ClientWatchEvent<RawObject>, ClientError>> {
        if self.pending_raw.is_empty() {
            return None;
        }
        let format = self.decoder.format();
        let parsed = match format {
            ContentFormat::Protobuf => {
                parse_proto_frame_slice(&self.pending_raw, self.max_frame_bytes)
            }
            ContentFormat::Json => parse_json_frame_slice(&self.pending_raw, self.max_frame_bytes),
            ContentFormat::Cbor => return None,
        };
        match parsed {
            Ok(Some((frame, consumed))) => {
                let ev = convert_watch_frame_zero_copy(frame, format, &self.pending_raw);
                self.pending_raw.advance(consumed);
                Some(ev)
            }
            Ok(None) => {
                // Incomplete tail frame (or trailing whitespace): hand off to
                // the incremental decoder so future chunks complete it.
                let tail = core::mem::take(&mut self.pending_raw);
                self.decoder.push(&tail);
                None
            }
            Err(e) => {
                self.pending_raw.clear();
                self.finished = true;
                Some(Err(ClientError::codec(format!("watch decode error: {e}"))))
            }
        }
    }

    fn poll_buffered(&mut self) -> Option<Result<ClientWatchEvent<RawObject>, ClientError>> {
        if let Some(ev) = self.poll_pending_raw() {
            return Some(ev);
        }
        if self.finished {
            return None;
        }
        let format = self.decoder.format();
        if !self.stream_eof || !self.decompressor_drained() {
            return match self.decoder.next_frame() {
                Ok(Some(frame)) => Some(convert_watch_frame(frame, format)),
                Ok(None) => None,
                Err(e) => {
                    self.finished = true;
                    Some(Err(ClientError::codec(format!("watch decode error: {e}"))))
                }
            };
        }

        // Underlying HTTP body (and any streaming decompressor) reached EOF:
        // flush any final complete JSON frame or detect a truncated trailing frame.
        match &mut *self.decoder {
            WatchDecoder::Json(d) => match d.finish() {
                Ok(Some(frame)) => Some(convert_watch_frame(frame, ContentFormat::Json)),
                Ok(None) => {
                    self.finished = true;
                    None
                }
                Err(e) => {
                    self.finished = true;
                    Some(Err(ClientError::codec(format!(
                        "watch stream ended with incomplete JSON frame: {e}"
                    ))))
                }
            },
            WatchDecoder::Proto(d) => {
                self.finished = true;
                match d.finish() {
                    Ok(()) => None,
                    Err(e) => Some(Err(ClientError::codec(format!(
                        "watch stream ended with incomplete protobuf frame: {e}"
                    )))),
                }
            }
        }
    }
}

impl WatchStream for RemoteWatch {
    type Item = RawObject;

    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<Self::Item>, ClientError>>> {
        let this = self.get_mut();
        loop {
            if this.finished {
                return Poll::Ready(None);
            }

            if let Some(ev) = this.poll_buffered() {
                return Poll::Ready(Some(ev));
            }
            if this.finished {
                return Poll::Ready(None);
            }

            if let Some(decomp) = this.decompressor.as_mut() {
                if decomp.has_pending_work() {
                    match decomp.step_into(&mut this.decoder) {
                        Ok(true) => continue,
                        Ok(false) => {
                            if decomp.has_pending_work() {
                                continue;
                            }
                        }
                        Err(e) => {
                            this.finished = true;
                            return Poll::Ready(Some(Err(e)));
                        }
                    }
                }
                if this.stream_eof && !decomp.eof_checked {
                    match decomp.finish_into(&mut this.decoder) {
                        Ok(_) => continue,
                        Err(e) => {
                            this.finished = true;
                            return Poll::Ready(Some(Err(e)));
                        }
                    }
                }
            }

            match Pin::new(&mut this.body).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    this.reset_idle_timer();
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            if let Some(decomp) = this.decompressor.as_mut() {
                                decomp.pending_in = data;
                                decomp.pending_pos = 0;
                            } else if this.decoder.is_empty() {
                                this.pending_raw = data;
                            } else {
                                this.decoder.push(&data);
                            }
                        }
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    this.finished = true;
                    return Poll::Ready(Some(Err(ClientError::stream_closed(format!(
                        "watch stream transport error: {err}"
                    )))));
                }
                Poll::Ready(None) => {
                    this.stream_eof = true;
                }
                Poll::Pending => {
                    if let Some(sleep) = this.idle_sleep.as_mut() {
                        if sleep.as_mut().poll(cx).is_ready() {
                            this.finished = true;
                            return Poll::Ready(Some(Err(ClientError::timeout(
                                "watch stream idle read timeout exceeded",
                            ))));
                        }
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

fn slice_or_copy(backing: &Bytes, slice: &[u8]) -> Bytes {
    let base = backing.as_ptr() as usize;
    let end = base.saturating_add(backing.len());
    let ptr = slice.as_ptr() as usize;
    if ptr >= base && ptr.saturating_add(slice.len()) <= end {
        backing.slice_ref(slice)
    } else {
        Bytes::copy_from_slice(slice)
    }
}

fn convert_watch_frame_zero_copy(
    frame: WatchFrame<'_>,
    format: ContentFormat,
    backing: &Bytes,
) -> Result<ClientWatchEvent<RawObject>, ClientError> {
    convert_watch_frame_with(frame, format, |slice| slice_or_copy(backing, slice))
}

fn convert_watch_frame(
    frame: WatchFrame<'_>,
    format: ContentFormat,
) -> Result<ClientWatchEvent<RawObject>, ClientError> {
    convert_watch_frame_with(frame, format, Bytes::copy_from_slice)
}

fn convert_watch_frame_with(
    frame: WatchFrame<'_>,
    format: ContentFormat,
    to_bytes: impl FnOnce(&[u8]) -> Bytes,
) -> Result<ClientWatchEvent<RawObject>, ClientError> {
    match frame.event {
        EventType::Added => {
            let rv = extract_object_rv(format, frame.object);
            let raw = RawObject::new(format, to_bytes(frame.object)).with_resource_version(rv);
            Ok(ClientWatchEvent::Added(raw))
        }
        EventType::Modified => {
            let rv = extract_object_rv(format, frame.object);
            let raw = RawObject::new(format, to_bytes(frame.object)).with_resource_version(rv);
            Ok(ClientWatchEvent::Modified(raw))
        }
        EventType::Deleted => {
            let rv = extract_object_rv(format, frame.object);
            let raw = RawObject::new(format, to_bytes(frame.object)).with_resource_version(rv);
            Ok(ClientWatchEvent::Deleted(raw))
        }
        EventType::Bookmark => {
            let (resource_version, initial_events_end) =
                decode_bookmark_metadata(format, frame.object)?;
            Ok(ClientWatchEvent::Bookmark {
                resource_version,
                initial_events_end,
            })
        }
        EventType::Error => {
            let body = EncodedBody::new(format, to_bytes(frame.object));
            let status = body.decode_status()?;
            Ok(ClientWatchEvent::error(status))
        }
    }
}

/// Watch stream adapter that buffers at most one peeked initial event (used by
/// [`watch_or_relist`] to detect immediate in-band `410 Expired` errors without
/// losing a valid first event).
#[derive(Debug)]
pub struct PeekedWatch<W: WatchStream> {
    first: Option<Result<ClientWatchEvent<W::Item>, ClientError>>,
    ended: bool,
    inner: W,
}

impl<W: WatchStream> PeekedWatch<W> {
    /// Wraps `inner` with no buffered initial event.
    #[inline]
    #[must_use]
    pub const fn new(inner: W) -> Self {
        Self {
            first: None,
            ended: false,
            inner,
        }
    }

    /// Borrows the underlying watch stream.
    #[inline]
    #[must_use]
    pub const fn inner(&self) -> &W {
        &self.inner
    }

    /// Consumes this wrapper and returns the underlying watch stream.
    #[inline]
    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W> WatchStream for PeekedWatch<W>
where
    W: WatchStream + Unpin,
    W::Item: Send + Unpin,
{
    type Item = W::Item;

    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<Self::Item>, ClientError>>> {
        let this = self.get_mut();
        if let Some(ev) = this.first.take() {
            return Poll::Ready(Some(ev));
        }
        if this.ended {
            return Poll::Ready(None);
        }
        Pin::new(&mut this.inner).poll_next_event(cx)
    }
}

/// Bounds applied during paginated relist in [`relist_and_watch_with_options`]
/// and [`watch_or_relist_with_options`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RelistOptions {
    /// Optional cap on total items accumulated across all continuation pages.
    pub max_items: Option<usize>,
    /// Optional cap on total continuation pages fetched.
    pub max_pages: Option<usize>,
}

impl Default for RelistOptions {
    fn default() -> Self {
        Self {
            max_items: Some(DEFAULT_MAX_RELIST_ITEMS),
            max_pages: Some(DEFAULT_MAX_RELIST_PAGES),
        }
    }
}

/// Outcome of a single relist-or-watch cycle: either a fresh watch opened
/// from the caller's `resourceVersion`, or a relist snapshot plus a resumed
/// watch anchored at the relist's `resourceVersion`.
#[derive(Debug)]
pub struct ResumedWatch<W> {
    /// Populated when a `410 Gone` / `410 Expired` triggered a full relist.
    pub relist_snapshot: Option<ListResult<RawObject>>,
    /// Active watch stream anchored at the current `resourceVersion`.
    pub stream: W,
    /// Resource version the resumed watch started from.
    pub resource_version: String,
}

type RelistFuture<'a, W> =
    Pin<Box<dyn Future<Output = Result<ResumedWatch<W>, ClientError>> + Send + 'a>>;

struct RecoveryParams<'a, C: RkClient> {
    client: &'a C,
    ctx: RequestContext,
    collection: CollectionRef,
    list_opts: ListOptions,
    watch_opts: WatchOptions,
    relist_opts: RelistOptions,
}

enum RecoveryState<'a, C: RkClient> {
    Initial {
        stream: C::Watch,
        recovery: Box<RecoveryParams<'a, C>>,
    },
    Relisting {
        fut: RelistFuture<'a, C::Watch>,
    },
    DrainingRelist {
        items: std::vec::IntoIter<RawObject>,
        relist_rv: String,
        next_stream: C::Watch,
    },
    Active(C::Watch),
    Done,
}

/// Non-blocking watch stream returned by [`watch_or_relist`] and
/// [`watch_or_relist_with_options`].
///
/// Opening an HTTP 200 watch returns immediately without waiting for the first
/// event. When polled, if the very first event from the initial watch is an
/// in-band `410 Gone` / `410 Expired` `Status` error (regardless of how long
/// the server took to emit it), this wrapper transparently runs
/// [`relist_and_watch_with_options`], emits every relisted item as
/// [`ClientWatchEvent::Added`], emits a
/// [`ClientWatchEvent::initial_events_end_bookmark`] carrying the replacement
/// collection's `resourceVersion`, and then seamlessly continues streaming from
/// the resumed watch.
pub struct RecoveringWatch<'a, C: RkClient> {
    state: RecoveryState<'a, C>,
    relisted_rv: Option<String>,
}

impl<C: RkClient> fmt::Debug for RecoveringWatch<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let phase = match &self.state {
            RecoveryState::Initial { .. } => "Initial",
            RecoveryState::Relisting { .. } => "Relisting",
            RecoveryState::DrainingRelist { .. } => "DrainingRelist",
            RecoveryState::Active(_) => "Active",
            RecoveryState::Done => "Done",
        };
        f.debug_struct("RecoveringWatch")
            .field("phase", &phase)
            .field("relisted_rv", &self.relisted_rv)
            .finish()
    }
}

impl<'a, C: RkClient> RecoveringWatch<'a, C> {
    fn from_initial(
        stream: C::Watch,
        client: &'a C,
        ctx: &RequestContext,
        collection: &CollectionRef,
        list_opts: &ListOptions,
        watch_opts: &WatchOptions,
        relist_opts: RelistOptions,
    ) -> ResumedWatch<Self> {
        ResumedWatch {
            relist_snapshot: None,
            stream: Self {
                state: RecoveryState::Initial {
                    stream,
                    recovery: Box::new(RecoveryParams {
                        client,
                        ctx: ctx.clone(),
                        collection: collection.clone(),
                        list_opts: list_opts.clone(),
                        watch_opts: watch_opts.clone(),
                        relist_opts,
                    }),
                },
                relisted_rv: None,
            },
            resource_version: watch_opts.resource_version.clone(),
        }
    }

    fn from_relist(r: ResumedWatch<C::Watch>) -> ResumedWatch<Self> {
        let rv = r.resource_version.clone();
        ResumedWatch {
            relist_snapshot: r.relist_snapshot,
            stream: Self {
                state: RecoveryState::Active(r.stream),
                relisted_rv: Some(rv),
            },
            resource_version: r.resource_version,
        }
    }

    /// Returns the collection `resourceVersion` established by a `410 Gone` /
    /// `410 Expired` relist, if recovery has completed.
    #[inline]
    #[must_use]
    pub fn relisted_resource_version(&self) -> Option<&str> {
        self.relisted_rv.as_deref()
    }
}

impl<C> WatchStream for RecoveringWatch<'_, C>
where
    C: RkClient,
    C::Watch: Unpin,
{
    type Item = RawObject;

    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<Self::Item>, ClientError>>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                RecoveryState::Initial { stream, .. } => {
                    match Pin::new(stream).poll_next_event(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(ev)) if is_watch_event_gone(&ev) => {
                            if let RecoveryState::Initial { recovery, .. } =
                                core::mem::replace(&mut this.state, RecoveryState::Done)
                            {
                                let RecoveryParams {
                                    client,
                                    ctx,
                                    collection,
                                    list_opts,
                                    watch_opts,
                                    relist_opts,
                                } = *recovery;
                                let fut = Box::pin(async move {
                                    relist_and_watch_with_options(
                                        client,
                                        &ctx,
                                        &collection,
                                        &list_opts,
                                        &watch_opts,
                                        relist_opts,
                                    )
                                    .await
                                });
                                this.state = RecoveryState::Relisting { fut };
                            }
                        }
                        Poll::Ready(Some(ev)) => {
                            if let RecoveryState::Initial { stream, .. } =
                                core::mem::replace(&mut this.state, RecoveryState::Done)
                            {
                                this.state = RecoveryState::Active(stream);
                            }
                            return Poll::Ready(Some(ev));
                        }
                        Poll::Ready(None) => {
                            this.state = RecoveryState::Done;
                            return Poll::Ready(None);
                        }
                    }
                }
                RecoveryState::Relisting { fut } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(resumed)) => {
                        let relist_rv = resumed.resource_version;
                        this.relisted_rv = Some(relist_rv.clone());
                        let items = resumed
                            .relist_snapshot
                            .map(|s| s.items)
                            .unwrap_or_default()
                            .into_iter();
                        this.state = RecoveryState::DrainingRelist {
                            items,
                            relist_rv,
                            next_stream: resumed.stream,
                        };
                    }
                    Poll::Ready(Err(err)) => {
                        this.state = RecoveryState::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                },
                RecoveryState::DrainingRelist { items, .. } => {
                    if let Some(item) = items.next() {
                        return Poll::Ready(Some(Ok(ClientWatchEvent::Added(item))));
                    }
                    if let RecoveryState::DrainingRelist {
                        relist_rv,
                        next_stream,
                        ..
                    } = core::mem::replace(&mut this.state, RecoveryState::Done)
                    {
                        this.state = RecoveryState::Active(next_stream);
                        return Poll::Ready(Some(Ok(
                            ClientWatchEvent::initial_events_end_bookmark(relist_rv),
                        )));
                    }
                }
                RecoveryState::Active(stream) => {
                    let res = Pin::new(stream).poll_next_event(cx);
                    if matches!(res, Poll::Ready(None)) {
                        this.state = RecoveryState::Done;
                    }
                    return res;
                }
                RecoveryState::Done => return Poll::Ready(None),
            }
        }
    }
}

/// Opens a watch at `watch_opts.resource_version`, transparently performing a
/// full paginated `list` + resumed `watch` if the server rejects the stale
/// `resourceVersion` with HTTP `410 Gone` / `410 Expired` OR emits an initial
/// in-band `ERROR` watch event carrying `410 Gone` / `410 Expired`.
///
/// When the initial HTTP 200 watch opens, this returns immediately without
/// blocking for a first watch event; in-band initial `410` recovery happens
/// transparently inside [`RecoveringWatch`] when polled.
pub async fn watch_or_relist<'a, C>(
    client: &'a C,
    ctx: &RequestContext,
    collection: &CollectionRef,
    list_opts: &ListOptions,
    watch_opts: &WatchOptions,
) -> Result<ResumedWatch<RecoveringWatch<'a, C>>, ClientError>
where
    C: RkClient,
    C::Watch: Unpin,
{
    watch_or_relist_with_options(
        client,
        ctx,
        collection,
        list_opts,
        watch_opts,
        RelistOptions::default(),
    )
    .await
}

fn is_watch_event_gone(ev: &Result<ClientWatchEvent<RawObject>, ClientError>) -> bool {
    match ev {
        Ok(ClientWatchEvent::Error(status)) => {
            ClientError::from_status((**status).clone()).is_gone()
        }
        Err(err) => err.is_gone(),
        Ok(_) => false,
    }
}

fn validate_relist_list_options(list_opts: &ListOptions) -> Result<(), ClientError> {
    if !list_opts.continue_.is_empty() {
        return Err(ClientError::invalid_argument(
            "relist_and_watch requires an empty initial ListOptions.continue_ token",
        ));
    }
    Ok(())
}

/// Like [`watch_or_relist`], with explicit [`RelistOptions`] caps on paginated
/// relist item and page counts.
pub async fn watch_or_relist_with_options<'a, C>(
    client: &'a C,
    ctx: &RequestContext,
    collection: &CollectionRef,
    list_opts: &ListOptions,
    watch_opts: &WatchOptions,
    relist_opts: RelistOptions,
) -> Result<ResumedWatch<RecoveringWatch<'a, C>>, ClientError>
where
    C: RkClient,
    C::Watch: Unpin,
{
    validate_relist_list_options(list_opts)?;
    match client.watch(ctx, collection, watch_opts).await {
        Ok(stream) => Ok(RecoveringWatch::from_initial(
            stream,
            client,
            ctx,
            collection,
            list_opts,
            watch_opts,
            relist_opts,
        )),
        Err(err) if err.is_gone() => relist_and_watch_with_options(
            client,
            ctx,
            collection,
            list_opts,
            watch_opts,
            relist_opts,
        )
        .await
        .map(RecoveringWatch::from_relist),
        Err(err) => Err(err),
    }
}

/// Non-generic state accumulator for paginated relist (curbs monomorphization).
struct RelistAccumulator {
    page_opts: ListOptions,
    seen_continues: BTreeSet<String>,
    all_items: Vec<RawObject>,
    collection_rv: Option<String>,
    first_self_link: String,
    pages_fetched: usize,
    relist_opts: RelistOptions,
}

impl RelistAccumulator {
    fn new(list_opts: &ListOptions, relist_opts: RelistOptions) -> Self {
        Self {
            page_opts: list_opts.clone(),
            seen_continues: BTreeSet::new(),
            all_items: Vec::new(),
            collection_rv: None,
            first_self_link: String::new(),
            pages_fetched: 0,
            relist_opts,
        }
    }

    fn check_page_budget(&self) -> Result<(), ClientError> {
        if let Some(max_pages) = self.relist_opts.max_pages {
            if self.pages_fetched >= max_pages {
                return Err(ClientError::codec(format!(
                    "paginated relist exceeded maximum page cap ({max_pages})"
                )));
            }
        }
        Ok(())
    }

    /// Incorporates one fetched page; returns `Ok(true)` when more pages remain.
    fn ingest_page(&mut self, page: ListResult<RawObject>) -> Result<bool, ClientError> {
        self.pages_fetched += 1;
        let page_rv = page.resource_version();
        if page_rv.is_empty() || page_rv == "0" {
            return Err(ClientError::codec(format!(
                "relist page {} missing valid collection resourceVersion (got {page_rv:?})",
                self.pages_fetched
            )));
        }
        match self.collection_rv.as_deref() {
            None => {
                self.collection_rv = Some(page_rv.to_owned());
                self.first_self_link.clone_from(&page.metadata.self_link);
            }
            Some(expected) if expected != page_rv => {
                return Err(ClientError::codec(format!(
                    "inconsistent collection resourceVersion across paginated relist: expected {expected:?}, got {page_rv:?}"
                )));
            }
            Some(_) => {}
        }
        if let Some(max_items) = self.relist_opts.max_items {
            let next_total = self.all_items.len().saturating_add(page.items.len());
            if next_total > max_items {
                return Err(ClientError::codec(format!(
                    "paginated relist exceeded maximum item cap ({max_items})"
                )));
            }
        }
        self.all_items.extend(page.items);
        let next_continue = page.metadata.continue_;
        if next_continue.is_empty() {
            return Ok(false);
        }
        if !self.seen_continues.insert(next_continue.clone()) {
            return Err(ClientError::codec(
                "paginated relist detected repeated continue token",
            ));
        }
        self.page_opts.continue_ = next_continue;
        self.page_opts.resource_version.clear();
        self.page_opts.resource_version_match.clear();
        Ok(true)
    }

    fn finish(self, watch_opts: &WatchOptions) -> (ListResult<RawObject>, WatchOptions, String) {
        let rv = self.collection_rv.unwrap_or_default();
        let snapshot = ListResult::new(
            ListMeta {
                self_link: self.first_self_link,
                resource_version: rv.clone(),
                continue_: String::new(),
                remaining_item_count: None,
                ..ListMeta::default()
            },
            self.all_items,
        );
        let mut resumed_opts = watch_opts.clone();
        resumed_opts.resource_version.clone_from(&rv);
        resumed_opts.send_initial_events = None;
        resumed_opts.resource_version_match = None;
        (snapshot, resumed_opts, rv)
    }
}

/// Performs a full paginated `list` across all `continue` tokens and opens a
/// fresh `watch` starting at the returned collection `ListMeta.resourceVersion`
/// (preserving selectors and bookmark settings).
pub async fn relist_and_watch<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    collection: &CollectionRef,
    list_opts: &ListOptions,
    watch_opts: &WatchOptions,
) -> Result<ResumedWatch<C::Watch>, ClientError> {
    relist_and_watch_with_options(
        client,
        ctx,
        collection,
        list_opts,
        watch_opts,
        RelistOptions::default(),
    )
    .await
}

/// Like [`relist_and_watch`], with explicit [`RelistOptions`] caps on total
/// items and continuation pages.
pub async fn relist_and_watch_with_options<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    collection: &CollectionRef,
    list_opts: &ListOptions,
    watch_opts: &WatchOptions,
    relist_opts: RelistOptions,
) -> Result<ResumedWatch<C::Watch>, ClientError> {
    validate_relist_list_options(list_opts)?;
    let mut acc = RelistAccumulator::new(list_opts, relist_opts);
    loop {
        acc.check_page_budget()?;
        let page = client.list(ctx, collection, &acc.page_opts).await?;
        if !acc.ingest_page(page)? {
            break;
        }
    }
    let (snapshot, resumed_opts, rv) = acc.finish(watch_opts);
    let stream = client.watch(ctx, collection, &resumed_opts).await?;
    Ok(ResumedWatch {
        relist_snapshot: Some(snapshot),
        stream,
        resource_version: rv,
    })
}
