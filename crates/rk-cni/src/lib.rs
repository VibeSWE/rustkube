//! # `rk-cni` — Spec-Strict CNI 1.0/1.1 Runner, `nsfs` NetNS Manager & Tailscale MTU Clamping
//!
//! `rk-cni` is RustKube's `#![forbid(unsafe_code)]`, zero-async-runtime `libcni`
//! equivalent for Track 08 (§2.3) and ADR-023:
//!
//! * **CNI 1.0.0 / 1.1.0 conformant** (`ADD` forward chain, `DEL` strict reverse
//!   chain, `CHECK`, `VERSION`, and CNI 1.1.0 `STATUS` / `GC`), and like
//!   upstream `libcni` (F-280) runs configs at 0.1.0 – 0.4.0 too (stock
//!   flannel's `0.3.1`), reading their results in the 1.0 shape.
//! * **Lexicographical config discovery** from `/etc/cni/net.d/*.{conflist,conf,json}`
//!   (ignoring hidden files and non-JSON files).
//! * **Write-ahead intent journal** (`pending` -> `committed` atomic rename +
//!   `fsync` at `/var/lib/cni/results/`) so crashes between `ADD` and journal
//!   commit never leak `host-local` IPAM allocations.
//! * **Per-sandbox concurrency locking** with an exclusive `GC` barrier (no global
//!   mutex serializing unrelated pods).
//! * **Pure-syscall `nsfs` netns management** (`unshare(CLONE_NEWNET)` +
//!   `mount_bind` + `NETLINK_ROUTE` `lo` bring-up via `rustix`, zero `unsafe`,
//!   zero `iproute2` subprocesses).
//! * **Automatic Tailscale `tailscale0` MTU clamping** (ADR-023 per-route
//!   `RTAX_MTU=1280` keeping pod `veth` at 1500+GSO/GRO, plus optional
//!   plugin-config clamping and explicit rejection of `flannel host-gw` over
//!   L3 TUN interfaces).
//! * **VXLAN overlay netlink** ([`overlay`]: `vxlan` device, permanent neighbour and
//!   `self` FDB entries, onlink routes with a preferred source, source policy rules,
//!   link / neighbour / rule dumps; [`ethtool`]: offload features over ethtool
//!   generic netlink), byte-for-byte the requests `iproute2` sends.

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

pub mod config;
pub mod error;
pub mod ethtool;
pub mod journal;
pub mod mtu;
pub mod netns;
pub mod overlay;
pub mod runtime;
pub mod types;

mod builtin;
mod exec;
mod lock;
mod netlink;
mod sha256;

pub use config::{
    NetworkConfigList, PluginConfig, discover_default_network, discover_default_network_strict,
    discover_network_configs,
};
pub use error::{
    CniError, CniErrorKind, CniPluginError, ERR_FAILED_DECODE, ERR_INCOMPATIBLE_VERSION,
    ERR_INVALID_ENV_VARS, ERR_INVALID_NETWORK_CONFIG, ERR_IO_FAILURE,
    ERR_PLUGIN_LIMITED_AVAILABILITY, ERR_PLUGIN_NOT_AVAILABLE, ERR_TRY_AGAIN_LATER,
    ERR_UNKNOWN_CONTAINER, ERR_UNSUPPORTED_FIELD,
};
pub use journal::{
    CommittedScan, DEFAULT_STATE_DIR, JOURNAL_DIGEST_HEX_LEN, JOURNAL_PREFIX_MAX_LEN, JournalEntry,
    JournalKeyName, JournalRecordScan, JournalState, ResultJournal,
    is_valid_journal_filename_prefix, journal_prefix_preimages, parse_journal_key_filename,
};
pub use mtu::{
    ARPHRD_NONE, ARPHRD_TUNNEL, ARPHRD_TUNNEL6, DEFAULT_FLANNEL_NET_CONF_PATH,
    DEFAULT_SYSFS_NET_DIR, EncapOverhead, MtuClampMode, MtuPolicy, ResolvedMtuPlan,
    TAILSCALE_IFACE, TAILSCALE_MTU, UnderlayInfo, apply_plugin_config_mtu,
    apply_pod_route_mtu_clamp, probe_interface, resolve_mtu_plan, validate_network_for_underlay,
    validate_network_for_underlay_with_flannel_conf,
};
pub use netlink::{KernelLinkInfo, KernelRoute};

/// Node-level IPv4 routes in the caller's network namespace, tagged with a
/// caller-owned routing protocol so only the caller's own routes are ever
/// replaced or deleted (the host-gw default pod network of
/// `rustkube-server-single::node_network`).
pub mod host_routes {
    pub use crate::netlink::{
        delete_ipv4_owned_route, encode_ipv4_owned_route, list_host_routes,
        replace_ipv4_owned_route,
    };
}

/// Pure, socket-free `NETLINK_ROUTE` wire codecs behind the netns helpers.
///
/// Hidden and unstable: exposed only so property tests and fuzzers can drive the
/// exact parsers that decode kernel replies (`tests/proptest_parsers.rs`).
#[doc(hidden)]
pub mod netlink_wire {
    pub use crate::netlink::{
        LinkLookup, MalformedNlmsg, NlMessages, NlMsg, RouteDumpProgress, decode_rtax_mtu,
        encode_route_replace, nl_messages, nlmsg_errno, parse_ack, parse_getlink_reply,
        parse_ifinfomsg, parse_route_dump, parse_rtmsg, rebuild_metrics_with_mtu,
    };
}
pub use netns::{
    DEFAULT_NETNS_DIR, DelNetns, NSFS_MAGIC, NetnsHandle, NetnsManager, PROC_SUPER_MAGIC,
    clamp_routes_mtu_in_netns, classify_del_netns, delete_netns_path, get_link_info_in_netns,
    list_routes_in_netns, run_in_netns,
};
pub use runtime::{CniRuntime, CniRuntimeConfig, DEFAULT_CONF_DIR, FailPoint, RecoveryReport};
pub use types::{
    Attachment, BandwidthConfig, CniCommand, CniResult, CniVersion, DnsConfig, Interface, IpConfig,
    IpRange, PodArgs, PortMapping, Route, RuntimeConfigInput, RuntimeDnsConfig, ValidAttachment,
    VersionInfo, derive_container_id, derive_sandbox_container_id,
};
