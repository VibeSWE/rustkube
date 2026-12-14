//! # `rk-proxy-nft` — Pure-Rust Transactional Linux `nf_tables` Netlink Backend
//!
//! Tier-1 netlink `NFNL_SUBSYS_NFTABLES` encoder, transactional applier, and
//! deterministic fake verifier for `rk-proxy` (superseding Phase-0 `rk-proxy-spike`
//! while keeping `#![forbid(unsafe_code)]`, zero `libnftnl`, and zero `nft`
//! subprocesses):
//!
//! * **Private `inet rustkube_proxy` table** with Tailscale-disjoint base-chain hook
//!   priorities (`mangle_forward = -150`, `prerouting/output = -110`,
//!   `filter_* = 0`, `postrouting = 110` — strictly isolated from Tailscale's
//!   `ts-*` tables, `-100`/`100` NAT hooks, `0x00ff_0000` fwmarks, and
//!   `100.64.0.0/10` CGNAT range).
//! * **Pure-Rust `AF_NETLINK` `NETLINK_NETFILTER` batch codec** with
//!   `NFNL_MSG_BATCH_BEGIN..END`, trailing `NFT_MSG_GETGEN` commit-fence
//!   verification (uniform across Linux `< 6.10` and `>= 6.10`), and
//!   generation-ID conflict retry.
//! * **Dual-stack IPv4/IPv6 incremental programming** via [`ProxyNftApplier`]
//!   with automatic `resync_full` recovery if the kernel reports `ENOENT`/`EEXIST`.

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

pub mod applier;
pub mod backend;
pub mod conntrack;
pub mod error;
pub mod fwmark;
pub mod ownership;
pub mod transaction;
pub mod wire;

pub use applier::{
    ApplyKind, ApplyReport, CHAIN_DNAT_SINGLE_V4, CHAIN_DNAT_SINGLE_V6, CHAIN_MARK_MASQ_V4,
    CHAIN_MARK_MASQ_V6, OWNER_MARKER_PREFIX, OwnedTeardown, ProxyNftApplier, SET_HAIRPIN_V4,
    SET_HAIRPIN_V6, SET_NODEPORT_ADDRS_V4, SET_NODEPORT_ADDRS_V6, SET_NODEPORT_DROP_V4,
    SET_NODEPORT_DROP_V6, SET_NODEPORT_REJECT_V4, SET_NODEPORT_REJECT_V6, SET_NODEPORT_VMAP_V4,
    SET_NODEPORT_VMAP_V6, SET_SVC_DNAT_SINGLE_V4, SET_SVC_DNAT_SINGLE_V6, SET_SVC_DROP_V4,
    SET_SVC_DROP_V6, SET_SVC_REJECT_V4, SET_SVC_REJECT_V6, SET_SVC_VMAP_V4, SET_SVC_VMAP_V6,
    TableOwnershipState, generation_object_name, kept_table_udp_frontends,
};
pub use backend::{
    CommitStats, DEFAULT_MAX_GENID_RETRIES, FakeBatchRecord, FakeChainState, FakeNftBackend,
    FakeNftState, FakeSetState, FakeTableState, NFNETLINK_RECV_TIMEOUT, NetlinkNftBackend,
    NftBackend, RouteSocketOpener, TableInventory,
};
pub use conntrack::{
    ConntrackCleaner, CtEntry, CtTuple, FakeConntrackCleaner, IPCTNL_MSG_CT_DELETE,
    IPCTNL_MSG_CT_GET, IPCTNL_MSG_CT_NEW, LocalRouteEntry, LocalRouteTable, NFNL_SUBSYS_CTNETLINK,
    NetlinkConntrackCleaner, UdpAllowedSourceRanges, UdpConntrackEviction, UdpConntrackTuple,
    UdpDstPrefixMatcher, UdpExposureOrigins, UdpExposurePolicy, UdpRevalidation,
    UdpSourceClassifier, UdpSourceEvictionPolicy, UdpStaleFilter, ct_entry_matches_removed,
    ct_entry_matches_targets, ct_msg_type, discover_local_node_port_addrs,
    discover_local_route_prefixes, discover_local_route_table, encode_ct_delete_request,
    encode_ct_dump_request, parse_ct_dump_datagram, parse_rtm_getaddr_datagram,
    parse_rtm_getroute_datagram, parse_rtm_getroute_entries_datagram,
    parse_rtm_getroute_table_datagram,
};
pub use error::{
    ERRNO_EACCES, ERRNO_EAFNOSUPPORT, ERRNO_EAGAIN, ERRNO_EBUSY, ERRNO_EEXIST, ERRNO_EINVAL,
    ERRNO_ENOENT, ERRNO_EOPNOTSUPP, ERRNO_EPERM, ERRNO_EPROTONOSUPPORT, ERRNO_ERESTART, NftError,
    NftErrorKind,
};
pub use fwmark::{
    RUSTKUBE_MASQ_MARK, RUSTKUBE_MASQ_MASK, TAILSCALE_BYPASS_MARK, TAILSCALE_RESERVED_MASK,
    TAILSCALE_SUBNET_MARK, nft_bitwise_and_params, nft_bitwise_or_params,
};
pub use ownership::{OWNERSHIP_NAME_PREFIX, TableOwnership};
pub use transaction::{
    CutoverGroup, NftOp, NftTransaction, PRIO_DSTNAT, PRIO_FILTER, PRIO_MANGLE_FORWARD,
    PRIO_SRCNAT, RUSTKUBE_TABLE, encode_dispatch_key, encode_endpoint, encode_endpoint_v4,
    encode_endpoint_v6, encode_hairpin_v4, encode_hairpin_v6, encode_nodeport_key,
    encode_svc_key_v4, encode_svc_key_v6, pack_op_groups_into_batches, pack_ops_into_batches,
    split_transaction_into_batches,
};
pub use wire::{
    AF_UNSPEC, BaseChainHook, BatchAckOutcome, BatchReplyFilter, ChainInfo,
    DEFAULT_MAX_NETLINK_DATAGRAM_BYTES, DecodedFrameHeader, FinalizedBatch,
    MAX_SET_ELEM_LIST_BYTES, MAX_SET_ELEMS_PER_MSG, NF_ACCEPT, NF_DROP, NF_INET_FORWARD,
    NF_INET_LOCAL_OUT, NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NFNL_BATCH_END_LEN,
    NFNL_BATCH_GENID, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFNL_SUBSYS_NFTABLES, NFPROTO_INET,
    NFPROTO_IPV4, NFPROTO_IPV6, NFT_MSG_DELCHAIN, NFT_MSG_DELRULE, NFT_MSG_DELSET,
    NFT_MSG_DELSETELEM, NFT_MSG_DELTABLE, NFT_MSG_GETCHAIN, NFT_MSG_GETGEN, NFT_MSG_GETSET,
    NFT_MSG_GETSETELEM, NFT_MSG_GETTABLE, NFT_MSG_NEWCHAIN, NFT_MSG_NEWGEN, NFT_MSG_NEWRULE,
    NFT_MSG_NEWSET, NFT_MSG_NEWSETELEM, NFT_MSG_NEWTABLE, NFT_USERDATA_MAXLEN, NFTA_FIB_F_DADDR,
    NFTA_FIB_F_SADDR, NFTA_TABLE_USERDATA, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_DUMP_INTR,
    NLM_F_EXCL, NLM_F_REQUEST, NLMSG_ERROR, NLMSG_HDRLEN, NftBatch, NftExpr, RTN_LOCAL, SetElem,
    SetElemData, SetSpec, TableOwnerProbe, align4, decode_batch_headers,
    encode_getchain_dump_all_request, encode_getchain_dump_request, encode_getgen_request,
    encode_getset_dump_request, encode_getsetelem_dump_request, encode_gettable_dump_request,
    encode_ifname16, nft_msg_type, nla_iter, parse_batch_ack, parse_batch_commit_reply,
    parse_chain_dump_datagram, parse_chain_info_dump_datagram, parse_genid_reply,
    parse_genid_reply_for_pid, parse_set_dump_datagram, parse_setelem_dump_datagram,
    parse_table_dump_datagram, validate_ifname, validate_nft_name,
};
