//! Runtime-agnostic, poll-based [`WatchStream`] and [`ClientWatchEvent`].
//!
//! Mirrors `rk-store-api::WatchCursor` with zero async-runtime or `futures-core`
//! dependencies so Tier-0 contracts remain completely runtime-agnostic.

use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use rk_api_meta::Status;

use crate::error::ClientError;
use crate::resource::RawObject;
use crate::typed::ResourceObject;

/// One event emitted by a Kubernetes watch stream.
#[derive(Clone, Debug, PartialEq)]
pub enum ClientWatchEvent<T> {
    /// Object created or entered the selector set (`ADDED`).
    Added(T),
    /// Object modified (`MODIFIED`).
    Modified(T),
    /// Object deleted or left the selector set (`DELETED`).
    Deleted(T),
    /// Progress bookmark (`BOOKMARK`) carrying the caught-up `resourceVersion`.
    Bookmark {
        /// Caught-up cluster `resourceVersion`.
        resource_version: String,
        /// `true` for the `k8s.io/initial-events-end` bookmark terminating a
        /// KEP-3157 WatchList snapshot.
        initial_events_end: bool,
    },
    /// Server-emitted watch error (`ERROR`, boxed so normal events stay compact).
    Error(Box<Status>),
}

const _: () = assert!(core::mem::size_of::<ClientWatchEvent<()>>() <= 40);
const _: () = assert!(core::mem::size_of::<ClientWatchEvent<RawObject>>() <= 72);

impl<T> ClientWatchEvent<T> {
    /// Constructs a regular progress bookmark event.
    #[must_use]
    pub fn bookmark(resource_version: impl Into<String>) -> Self {
        Self::Bookmark {
            resource_version: resource_version.into(),
            initial_events_end: false,
        }
    }

    /// Constructs the KEP-3157 `k8s.io/initial-events-end` bookmark event.
    #[must_use]
    pub fn initial_events_end_bookmark(resource_version: impl Into<String>) -> Self {
        Self::Bookmark {
            resource_version: resource_version.into(),
            initial_events_end: true,
        }
    }

    /// Constructs a server-emitted watch error event.
    #[must_use]
    pub fn error(status: Status) -> Self {
        Self::Error(Box::new(status))
    }

    /// Canonical Kubernetes watch event type string.
    #[inline]
    #[must_use]
    pub const fn type_str(&self) -> &'static str {
        match self {
            Self::Added(_) => "ADDED",
            Self::Modified(_) => "MODIFIED",
            Self::Deleted(_) => "DELETED",
            Self::Bookmark { .. } => "BOOKMARK",
            Self::Error(_) => "ERROR",
        }
    }

    /// Borrows the event object for `Added`/`Modified`/`Deleted`.
    #[inline]
    #[must_use]
    pub fn object(&self) -> Option<&T> {
        match self {
            Self::Added(obj) | Self::Modified(obj) | Self::Deleted(obj) => Some(obj),
            Self::Bookmark { .. } | Self::Error(_) => None,
        }
    }

    /// Consumes the event and returns the object for `Added`/`Modified`/`Deleted`.
    #[inline]
    #[must_use]
    pub fn into_object(self) -> Option<T> {
        match self {
            Self::Added(obj) | Self::Modified(obj) | Self::Deleted(obj) => Some(obj),
            Self::Bookmark { .. } | Self::Error(_) => None,
        }
    }

    /// `true` when this is the WatchList `k8s.io/initial-events-end` bookmark.
    #[inline]
    #[must_use]
    pub const fn is_initial_events_end(&self) -> bool {
        matches!(
            self,
            Self::Bookmark {
                initial_events_end: true,
                ..
            }
        )
    }

    /// Fallibly maps the object payload (`Added`/`Modified`/`Deleted`) while
    /// passing `Bookmark` and `Error` through unchanged.
    pub fn try_map<U, E>(
        self,
        f: impl FnOnce(T) -> Result<U, E>,
    ) -> Result<ClientWatchEvent<U>, E> {
        match self {
            Self::Added(v) => Ok(ClientWatchEvent::Added(f(v)?)),
            Self::Modified(v) => Ok(ClientWatchEvent::Modified(f(v)?)),
            Self::Deleted(v) => Ok(ClientWatchEvent::Deleted(f(v)?)),
            Self::Bookmark {
                resource_version,
                initial_events_end,
            } => Ok(ClientWatchEvent::Bookmark {
                resource_version,
                initial_events_end,
            }),
            Self::Error(status) => Ok(ClientWatchEvent::Error(status)),
        }
    }
}

/// Runtime-agnostic poll-based Kubernetes watch stream.
///
/// Mirrors `std::future::Future`'s polling contract so any executor (`tokio`,
/// deterministic simulator `rk-dst`, or manual tests) can drive a watch without
/// coupling `rk-client-api` to an async runtime.
pub trait WatchStream: Send {
    /// Object payload type carried inside [`ClientWatchEvent`].
    type Item;

    /// Polls for the next watch event.
    ///
    /// * `Poll::Pending`: no event ready yet; the task waker in `cx` is registered.
    /// * `Poll::Ready(Some(Ok(ev)))`: next watch event delivered.
    /// * `Poll::Ready(Some(Err(err)))`: terminal or recoverable watch error (e.g. `410 Gone`).
    /// * `Poll::Ready(None)`: watch stream ended cleanly (e.g. server timeout expired).
    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<Self::Item>, ClientError>>>;

    /// Returns a [`Future`] resolving to the next watch event.
    #[inline]
    fn next_event(&mut self) -> NextWatchEvent<'_, Self>
    where
        Self: Unpin + Sized,
    {
        NextWatchEvent { stream: self }
    }

    /// Non-blocking single poll using [`Waker::noop`].
    #[inline]
    fn try_poll_next_event(
        &mut self,
    ) -> Poll<Option<Result<ClientWatchEvent<Self::Item>, ClientError>>>
    where
        Self: Unpin,
    {
        let mut cx = Context::from_waker(Waker::noop());
        Pin::new(self).poll_next_event(&mut cx)
    }
}

/// [`Future`] returned by [`WatchStream::next_event`].
#[derive(Debug)]
pub struct NextWatchEvent<'a, S: ?Sized> {
    stream: &'a mut S,
}

impl<S: WatchStream + Unpin + ?Sized> Future for NextWatchEvent<'_, S> {
    type Output = Option<Result<ClientWatchEvent<S::Item>, ClientError>>;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.get_mut().stream).poll_next_event(cx)
    }
}

/// Static-dispatch watch stream paired with [`crate::TransportClient`].
#[derive(Debug)]
pub enum TransportWatchStream<L, R> {
    /// Watch stream originating from the in-process `Loopback` pipeline.
    Loopback(L),
    /// Watch stream originating from the `Remote` HTTP/2 mTLS transport.
    Remote(R),
}

impl<L, R, T> WatchStream for TransportWatchStream<L, R>
where
    L: WatchStream<Item = T> + Unpin,
    R: WatchStream<Item = T> + Unpin,
{
    type Item = T;

    #[inline]
    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<T>, ClientError>>> {
        match self.get_mut() {
            Self::Loopback(inner) => Pin::new(inner).poll_next_event(cx),
            Self::Remote(inner) => Pin::new(inner).poll_next_event(cx),
        }
    }
}

/// Zero-allocation typed decoding adapter over a dynamic [`WatchStream`] of [`RawObject`].
#[derive(Debug)]
pub struct MappedWatchStream<S, T> {
    inner: S,
    _marker: PhantomData<fn() -> T>,
}

impl<S, T> MappedWatchStream<S, T> {
    /// Wraps a raw [`WatchStream`] so each object event is decoded into `T`.
    #[inline]
    #[must_use]
    pub const fn new(inner: S) -> Self {
        Self {
            inner,
            _marker: PhantomData,
        }
    }

    /// Consumes the adapter and returns the underlying raw stream.
    #[inline]
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S, T> WatchStream for MappedWatchStream<S, T>
where
    S: WatchStream<Item = RawObject> + Unpin,
    T: ResourceObject,
{
    type Item = T;

    fn poll_next_event(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<ClientWatchEvent<T>, ClientError>>> {
        match Pin::new(&mut self.get_mut().inner).poll_next_event(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Some(Ok(ev))) => Poll::Ready(Some(ev.try_map(|raw| T::decode(&raw.body)))),
        }
    }
}
