//! # `rk-informer` — Tier 1 zero-copy `SharedInformer` hub (Track 06)
//!
//! Provides single-reflector, zero-`DeepCopy` shared informer caches over
//! [`rk_client_api::RkClient`] and [`rk_meta_soa`]:
//!
//! * **Zero-copy immutable store & concurrent [`Lister<T>`]:** every cached
//!   object lives in a single `Arc<T>` shared across [`Lister<T>`] snapshots and
//!   event handler notifications (`Arc::ptr_eq` preserved). Snapshot reads
//!   acquire a brief shared [`tokio::sync::watch`] read lock to clone an
//!   immutable snapshot `Arc` without touching the writer mutex; label-selector
//!   queries acquire a brief shared [`std::sync::RwLock`] read lock over the
//!   `rk-meta-soa` Bloom table and its paired snapshot.
//! * **Secondary indexes + `rk-meta-soa` Bloom label selectors:** arbitrary
//!   named [`IndexDef<T>`] extractors (`spec.nodeName`, [`INDEX_BY_OWNER_UID`],
//!   etc.) alongside an epoch-swept [`rk_meta_soa::HotMetaTable`] for
//!   Bloom-accelerated label selector queries with bounded memory.
//! * **Reflector state machine:** supports both classic `List` → `Watch(rv)` and
//!   KEP-3157 `WatchList` (`sendInitialEvents=true` → `initial-events-end`
//!   bookmark → live stream), `410 Gone` / `Expired` full relist recovery with
//!   exact synthetic `Added`/`Modified`/`Deleted` deltas, `BOOKMARK` progress
//!   tracking, exponential backoff with deterministic jitter, and structured
//!   shutdown.
//! * **Bounded fan-out & optional local resync:** bounded
//!   [`tokio::sync::mpsc`] subscriptions with explicit [`OverflowPolicy`]
//!   backpressure, zero-channel inline synchronous handlers, and optional local
//!   periodic resync (`Resync(Arc<T>)`) without API server calls.
//! * **Bounded memory:** eviction-free `max_objects` cap enforcement prevents
//!   runaway API responses from OOMing the process.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

mod bucket;
pub mod clock;
pub mod error;
pub mod events;
pub mod factory;
pub mod feed;
pub mod index;
pub mod informer;
pub mod key;
pub mod store;

pub use rk_api_meta;
pub use rk_client_api;
pub use rk_meta_soa;

pub use clock::{
    BackoffConfig, BackoffState, InformerClock, ManualClock, ShutdownController, ShutdownSignal,
};
pub use error::{InformerError, InformerErrorKind};
pub use events::{
    EventSubscription, HandlerId, InformerEvent, MAX_SUBSCRIPTION_CAPACITY, OverflowPolicy,
    SubscriptionConfig, SyncHandlerGuard,
};
pub use factory::{FactoryHandle, SharedInformerFactory};
pub use feed::{DEFAULT_FEED_WARN_AFTER, FeedHealth, FeedHealthHook};
pub use index::{INDEX_BY_NAMESPACE, INDEX_BY_OWNER_UID, IndexDef, IndexFunc};
pub use informer::{
    DEFAULT_LIST_PAGE_LIMIT, InformerConfig, InformerStats, SharedIndexInformer, SyncMode,
};
pub use key::ObjectKey;
pub use store::{Lister, StoreSnapshot};
