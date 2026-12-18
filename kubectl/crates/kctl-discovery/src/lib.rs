//! Tier-1 Aggregated Discovery v2 client, compact binary disk cache, and RESTMapper for `kctl`.
//!
//! Features:
//! * Aggregated Discovery v2/v2beta1 `GET /api` + `GET /apis` with Accept negotiation,
//!   `ETag` / `304 Not Modified` revalidation, and automatic legacy `APIVersions` /
//!   `APIGroupList` per-group fallback,
//! * compact length-prefixed binary cache (`KDSC` magic + version + length + checksum) encoded
//!   into `ScratchBuf`, written via unique temp files and atomic rename, and decoded without JSON,
//! * upstream-compatible [`RestMapper`] resolution by plural/singular/kind/shortname,
//!   `GVK` lookup for manifests, category expansion (`all`), and a built-in offline catalog.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod cache;
pub mod error;
pub mod fetch;
pub mod mapper;
pub mod types;

use std::time::{SystemTime, UNIX_EPOCH};

pub use cache::{
    CACHE_MAGIC, CACHE_VERSION, cache_path_for_server, decode_cache, encode_cache,
    fetch_fresh_and_save, invalidate_cache, load_cache, load_or_fetch, save_cache,
};
pub use error::{DiscoveryError, DiscoveryErrorKind};
pub use fetch::{ACCEPT_AGGREGATED_DISCOVERY_V2, fetch_discovery};
pub use mapper::RestMapper;
pub use types::{ApiResource, DiscoverySnapshot, ResourceScope};

mod builtin;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
