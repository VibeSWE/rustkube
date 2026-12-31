//! Tier-1 pooled HTTP/2 Kubernetes remote client for `kctl`.
//!
//! Features:
//! * kubeconfig-driven bearer token, Basic auth, mTLS, exec credential plugin, and
//!   impersonation header support,
//! * pure-Rust `rustls` (`ring`) TLS with custom CA bundles, client certificates, optional
//!   explicit `insecure_skip_tls_verify`, SNI override, ALPN `h2`/`http/1.1`, plain HTTP
//!   endpoints, and HTTP CONNECT proxy tunneling,
//! * Kubernetes REST URL/query construction with RFC 3986 percent-encoding,
//! * pooled HTTP/2 GET/LIST/CRUD/PATCH/SSA/DELETE operations with `k8s\0` protobuf
//!   negotiation (`Accept: application/vnd.kubernetes.protobuf,application/json;q=0.9`),
//!   `Table` accept, CRD `406 Not Acceptable` JSON fallback, gzip response decompression,
//!   bounded response bodies, and `ETag`/`304 Not Modified` support,
//! * streaming NDJSON and length-prefixed protobuf watches with KEP-3157 WatchList bookmark
//!   detection, clean EOF, and `410 Gone` reporting,
//! * bounded-concurrency wave-preserving batch apply/delete helpers.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]

pub mod batch;
pub mod client;
pub mod error;
pub mod tls;
pub mod url;
pub mod watch;

pub use batch::{ApplyBatchOptions, BatchObject, DeleteBatchOptions, batch_wave_for_gvr};
pub use client::{
    ACCEPT_PROTOBUF_OR_JSON, ACCEPT_TABLE_OR_JSON, ClientOptions, CreateOptions,
    DEFAULT_BATCH_CONCURRENCY, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_WATCH_FRAME_BYTES,
    DeleteCollectionOptions, DeleteOptions, GetOptions, KubeClient, ListAllPages, ListOptions,
    PatchOptions, PatchType, RawResponse, UpdateOptions, WirePreference, fetch_url_bytes,
    fetch_url_bytes_blocking,
};
pub use error::{ClientError, ClientErrorKind};
pub use kctl_kubeconfig::{ResolvedClientConfig, SecretBytes, SecretString};
pub use kctl_wire::{Status, WatchEventType, WireFormat};
pub use tls::{HttpsConnector, Transport};
pub use url::{
    Gvr, api_root, apis_root, check_name, check_namespace, collection_path, core_resource_path,
    core_version_path, encode_query, group_resource_path, group_version_path, healthz_path,
    item_path, join_path_query, livez_path, openapi_v3_api_path, openapi_v3_path,
    percent_encode_path_segment, percent_encode_query_component, readyz_path, resource_path,
    subresource_path, version_path,
};
pub use watch::{WatchEvent, WatchOptions, WatchStream};
