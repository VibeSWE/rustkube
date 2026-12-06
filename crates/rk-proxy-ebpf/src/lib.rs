//! # `rk-proxy-ebpf` — cgroup `sock_addr` TCP Socket-LB Fast Path (`hybrid` mode)
//!
//! Phase-3 layer of the Service proxy (ADR-008 / ADR-023 / ADR-024): for TCP
//! sockets created inside a node-scoped workload cgroup (and allowed by
//! `rk_netns`), `cgroup/connect{4,6}` rewrites admissible Service frontends to
//! one backend **before** the first packet exists, and
//! `cgroup/getpeername{4,6}` backed by `BPF_MAP_TYPE_SK_STORAGE` restores the
//! original `(VIP, vport)` so `getpeername()` never exposes the rewritten
//! backend tuple.
//!
//! nftables (`rk-proxy-nft`) stays the complete dataplane underneath: UDP
//! (conntrack), SCTP, `loadBalancerSourceRanges`, masqueraded external
//! frontends (`externalTrafficPolicy: Cluster`), source-split
//! `externalTrafficPolicy: Local` frontends, zero-endpoint rejects, and
//! forwarded traffic (such as Tailscale proxy pods) are handled there
//! unchanged.
//!
//! * [`abi`]: `#[repr(C)]` map keys/values with `size_of` / `align_of` /
//!   `offset_of` guards and a conservative Linux 6.12 `<= 2 MiB` map budget as
//!   a `const` assert.
//! * [`prog`]: hand-assembled `connect{4,6}` + `getpeername{4,6}` programs
//!   (no clang / nightly / bpftool needed).
//! * [`desired`]: `ProxyState -> frontends` with exact nftables policy/NAT
//!   parity, VIP tuple reservation, and non-root cgroup validation.
//! * [`sync`]: [`EbpfMapSync`], the ordered retire-first / backend-before-frontend
//!   diff engine with stable ids, budget admission, at-capacity replacement,
//!   and stale-entry pruning.
//! * [`backend`]: [`BpfMapBackend`] + the [`InMemoryBpfMaps`] mock.
//! * [`hybrid`]: [`HybridDataplane`], graceful fallback to nftables-only.
//! * [`pins`]: bpffs-safe pin layout ([`encode_pin_component`]) and release
//!   of retired cgroups' pins ([`cleanup_retired_cgroup_pins`]).
//! * `linux` (Linux only): [`LinuxSocketLb`], the `bpf(2)` loader.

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

pub mod abi;
pub mod backend;
pub mod desired;
pub mod error;
pub mod hybrid;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod pins;
pub mod prog;
pub mod sync;
#[cfg(target_os = "linux")]
mod sys;

pub use abi::{
    ASSUMED_POSSIBLE_CPUS, AffinityKey, AffinityVal, BackendKey, BackendVal, BpfPod,
    MAP_BUDGET_BYTES, MAP_SPECS, MapKind, MapSpec, NetnsKey, NetnsVal, SkRevNatVal, SvcKeyV4,
    SvcKeyV6, SvcVal, total_memlock_upper_bound,
};
pub use backend::{BpfMapBackend, InMemoryBpfMaps, MapOp, OpKind};
#[cfg(unix)]
pub use desired::CgroupDirFd;
pub use desired::{
    CGROUP_ROOT_PATH, DEFAULT_CGROUP_PATH, DEFAULT_PIN_ROOT, EbpfConfig, FrontendKey, FrontendKind,
    FrontendSpec, NetnsScope, SkipCounts, compile_frontends, local_origin_endpoints,
};
pub use error::{EbpfError, EbpfErrorKind};
pub use hybrid::{
    FallbackReason, FallbackStage, FastPathOutcome, FastPathStatus, HybridDataplane, SocketLbSync,
    open_hybrid,
};
#[cfg(target_os = "linux")]
pub use linux::LinuxSocketLb;
pub use pins::{
    CGROUP_PIN_PREFIX, PINNED_OBJECTS, cgroup_pin_dir, cleanup_retired_cgroup_pins,
    encode_pin_component, node_pin_dir_in, reap_stale_cgroup_pins,
};
pub use sync::{EbpfMapSync, MapImage, SvcKey, SyncReport};
