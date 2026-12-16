//! # `rk-dns-wire` — Zero-Alloc Node-Local Cluster DNS (ADR-023)
//!
//! Tier-1 hot `opt-level = 3` kernel crate implementing a self-contained,
//! zero-async, zero-allocation-per-query Kubernetes DNS Specification 1.1.0
//! wire codec, immutable cluster catalog, and batched `recvmmsg`/`sendmmsg`
//! UDP + TCP server:
//!
//! * **Zero-Alloc RFC 1035 + EDNS0 Wire Codec ([`wire`]):** Header/question/OPT
//!   parser with compression pointer loop protection, `BADVERS` enforcement,
//!   in-place `&mut [u8]` encoder with `0xC0 0x0C` QNAME & suffix compression,
//!   and strict `1,232 B` EDNS0 UDP cap with atomic `TC = 1` truncation.
//! * **Immutable Lock-Free Cluster Catalog ([`catalog`]):** Arena-packed flat
//!   tables with FNV-1a open-addressed indices answering ClusterIP (IPv4/IPv6
//!   dual-stack), Headless (`clusterIP: None` + StatefulSet per-pod hostnames +
//!   synthesized dashed-IP targets), ExternalName (`CNAME`), named-port `SRV`,
//!   Pod IP (`<ip>.<ns>.pod.<domain>`), reverse `PTR` (`in-addr.arpa` /
//!   `ip6.arpa`), `dns-version.<domain>` `TXT "1.1.0"`, O(1) `ndots:5`
//!   fast-`NXDOMAIN` + static SOA, and RFC-exact `NOERROR/NODATA`.
//! * **32-Packet Slab `recvmmsg`/`sendmmsg` Server ([`server`], [`mmsg`]):**
//!   Pre-allocated `32 × 1,232 B` (`< 40 KiB`) packet slab, optional RFC 1035
//!   TCP listener for truncated retries, live atomic catalog hot-swap via
//!   [`CatalogHandle`], and optional upstream UDP forwarding.

#![deny(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod cache;
pub mod catalog;
pub mod error;
#[cfg(unix)]
pub mod mmsg;
pub mod scratch;
#[cfg(unix)]
pub mod server;
pub mod wire;

pub use cache::{
    DEFAULT_UPSTREAM_CACHE_BYTES, DEFAULT_UPSTREAM_CACHE_ENTRIES,
    DEFAULT_UPSTREAM_CACHE_MAX_NEGATIVE_TTL_SECS, DEFAULT_UPSTREAM_CACHE_MAX_POSITIVE_TTL_SECS,
    DEFAULT_UPSTREAM_CACHE_MIN_TTL_SECS, UpstreamCacheConfig,
};

pub use catalog::{
    CatalogBuilder, CatalogConfig, DEFAULT_CLUSTER_DOMAIN, DEFAULT_NEGATIVE_TTL_SECONDS,
    DEFAULT_TTL_SECONDS, DnsCatalog, EndpointRecord, K8S_DNS_SPEC_VERSION,
    OUTCOME_FLAG_AUTHORITATIVE, OUTCOME_FLAG_CHASE_CNAME, OUTCOME_FLAG_NODATA,
    OUTCOME_FLAG_TRUNCATED, PodLookupMode, PodRecord, PortProtocol, ResolveOutcome, ServiceKind,
    ServicePort, ServiceRecord, parse_dashed_pod_ip, parse_reverse_arpa,
};
pub use error::{DnsError, DnsErrorKind};
#[cfg(unix)]
pub use mmsg::{UDP_BATCH_SIZE, UDP_SLAB_BYTES, UDP_SLOT_SIZE, UdpBatchSlab};
pub use scratch::ScratchBuf;
#[cfg(unix)]
pub use server::{
    CatalogHandle, DnsServer, DnsServerConfig, ServerStats, ServerStatsSnapshot, TCP_RETAIN_BYTES,
    UDP_FORWARD_MAX_INFLIGHT, UDP_FORWARD_SLOTS, UdpForwardLease, UdpForwardPool,
};
pub use wire::{
    AppendOutcome, DNS_HEADER_LEN, DnsClass, DnsHeader, EDNS_OPT_RR_LEN, EdnsOpt,
    MAX_COMPRESSION_JUMPS, MAX_EDNS_UDP_PAYLOAD, MAX_EDNS_UDP_PAYLOAD_U16, MAX_LABEL_LEN,
    MAX_LABELS, MAX_NAME_WIRE_LEN, MAX_TCP_MESSAGE_LEN, MAX_UDP_PAYLOAD_LEGACY,
    MAX_UDP_PAYLOAD_LEGACY_U16, Opcode, ParseOutcome, ParsedQuery, QNAME_COMPRESSION_PTR, Rcode,
    RecordType, ResponseBuilder, SoaParams, Transport, WireName, WireParseFail,
    encode_error_response, encode_query, parse_query, wire_eq_ignore_ascii_case,
    write_edns_opt_bytes,
};
