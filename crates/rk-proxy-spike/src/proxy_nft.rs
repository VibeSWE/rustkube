//! Incremental `nf_tables` ClusterIP Service proxy built on our zero-`unsafe`
//! pure-Rust [`crate::nfnetlink`] client (ADR-008 / ADR-020 / ADR-023).
//!
//! Architecture:
//! * Private `inet rustkube_proxy` table — completely isolated from Tailscale's
//!   tables (`ts-*` / `tailscale_sim`), with idempotent atomic bootstrap and clean
//!   atomic teardown via `NFT_MSG_DELTABLE`.
//! * **Single-backend Services:** O(1) lookup in `@svc_dnat_single_v4`
//!   (`ip daddr . meta l4proto . th dport` -> `backend_ip . backend_port`) with
//!   inline bitwise-OR `meta mark |= 0x4000` and zero per-service or
//!   per-endpoint chains (`<= 2` netlink ops for steady-state single-backend updates).
//! * **Multi-backend Services:** O(1) verdict-map dispatch `@svc_vmap_v4` ->
//!   generation-versioned per-service chain `svc_<key>_<gen>` executing
//!   `numgen inc mod N map @ep_<key>_<gen>` concatenated DNAT (zero per-endpoint chains).
//! * **Zero-endpoint Services:** O(1) lookup in `@svc_reject_v4` emitting
//!   deterministic TCP RST / ICMPX port-unreachable (`ECONNREFUSED`).
//! * **Hairpin (Pod -> ClusterIP -> Self):** Single global O(1) rule in
//!   `postrouting` (`ct status dnat ip saddr . ip daddr @hairpin_v4 masquerade`),
//!   maintained via reference-counted backend IPs so removed backends never leak.
//! * **Tailscale 1280-MTU MSS clamping:** SYN-only TCP MSS clamp in
//!   `mangle_forward` on `tailscale0` egress (`rt tcpmss`) and ingress (`1240`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use crate::error::SpikeError;
use crate::fwmark::{
    COMBINED_BYPASS_AND_RUSTKUBE_MARK, COMBINED_SUBNET_AND_RUSTKUBE_MARK, RUSTKUBE_MASQ_MARK,
    RUSTKUBE_MASQ_MASK, TAILSCALE_BYPASS_MARK, TAILSCALE_SUBNET_MARK, nft_bitwise_and_params,
    nft_bitwise_or_params,
};
use crate::nfnetlink::{
    BaseChainHook, IPS_DST_NAT, NF_ACCEPT, NF_INET_FORWARD, NF_INET_LOCAL_OUT,
    NF_INET_POST_ROUTING, NF_INET_PRE_ROUTING, NFPROTO_INET, NFPROTO_IPV4, NFT_BYTEORDER_HTON,
    NFT_CMP_EQ, NFT_CMP_NEQ, NFT_CT_STATUS, NFT_DATA_VERDICT, NFT_GOTO, NFT_META_IIFNAME,
    NFT_META_L4PROTO, NFT_META_MARK, NFT_META_NFPROTO, NFT_META_OIFNAME, NFT_NAT_DNAT,
    NFT_NG_INCREMENTAL, NFT_PAYLOAD_NETWORK_HEADER, NFT_PAYLOAD_TRANSPORT_HEADER, NFT_REG_1,
    NFT_REG_VERDICT, NFT_REG32_01, NFT_REG32_02, NFT_REJECT_ICMPX_PORT_UNREACH,
    NFT_REJECT_ICMPX_UNREACH, NFT_REJECT_TCP_RST, NFT_RT_TCPMSS, NFT_SET_MAP, NftBatch, NftClient,
    NftExpr, RuleCounter, SetElem, SetElemData, SetSpec, TCPOPT_MAXSEG, validate_nft_name,
};
use crate::rtnetlink::validate_ifname;

/// Default private `nf_tables` table name owned by RustKube.
pub const RUSTKUBE_TABLE: &str = "rustkube_proxy";

/// Default interface name for Tailscale's 1280-MTU L3 TUN device.
pub const TAILSCALE_IFACE: &str = "tailscale0";

/// IPv4 TCP MSS for a 1280-byte MTU (`1280 - 20 IPv4 - 20 TCP = 1240`).
pub const TAILSCALE_IPV4_MSS: u16 = 1240;

// Informational nftables datatype IDs (`include/datatype.h`) so `nft list ruleset`
// renders human-readable map/set declarations.
const TYPE_INTEGER: u32 = 1;
const TYPE_IPADDR: u32 = 7;
const TYPE_INET_PROTO: u32 = 12;
const TYPE_INET_SERVICE: u32 = 13;

const KEY_TYPE_SVC_V4: u32 = (TYPE_IPADDR << 12) | (TYPE_INET_PROTO << 6) | TYPE_INET_SERVICE;
const DATA_TYPE_ENDPOINT_V4: u32 = (TYPE_IPADDR << 6) | TYPE_INET_SERVICE;
const KEY_TYPE_HAIRPIN_V4: u32 = (TYPE_IPADDR << 6) | TYPE_IPADDR;

const SET_SVC_DNAT_SINGLE_V4: &str = "svc_dnat_single_v4";
const SET_SVC_VMAP_V4: &str = "svc_vmap_v4";
const SET_SVC_REJECT_V4: &str = "svc_reject_v4";
const SET_HAIRPIN_V4: &str = "hairpin_v4";

/// Transport protocol supported by Kubernetes Services.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Protocol {
    /// TCP (`IPPROTO_TCP = 6`).
    Tcp = 6,
    /// UDP (`IPPROTO_UDP = 17`).
    Udp = 17,
}

/// Unique IPv4 ServicePort lookup key `(cluster_ip, proto, port)`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ServiceKey {
    /// Service ClusterIP (or NodePort/VIP) IPv4 address.
    pub cluster_ip: Ipv4Addr,
    /// L4 protocol (TCP or UDP).
    pub proto: Protocol,
    /// Service port.
    pub port: u16,
}

impl ServiceKey {
    /// Encode as a 12-byte `nf_tables` concatenated key matching:
    /// `ip daddr` (4B BE) + `meta l4proto` (1B + 3B zero pad) + `th dport` (2B BE + 2B zero pad).
    #[must_use]
    pub fn encode_concat(&self) -> [u8; 12] {
        let ip = self.cluster_ip.octets();
        let port = self.port.to_be_bytes();
        [
            ip[0],
            ip[1],
            ip[2],
            ip[3],
            self.proto as u8,
            0,
            0,
            0,
            port[0],
            port[1],
            0,
            0,
        ]
    }

    /// Deterministic short chain/map suffix for multi-backend services.
    #[must_use]
    pub fn short_id(&self) -> String {
        let ip = u32::from(self.cluster_ip);
        format!("{ip:08x}_{:02x}_{:04x}", self.proto as u8, self.port)
    }
}

/// Concrete IPv4 backend pod endpoint `(ip, port)`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BackendEndpoint {
    /// Backend pod IPv4 address.
    pub ip: Ipv4Addr,
    /// Backend targetPort.
    pub port: u16,
}

impl BackendEndpoint {
    /// Encode as an 8-byte `nf_tables` concatenated DNAT value matching:
    /// `ipv4_addr` (4B BE in `NFT_REG_1`) + `inet_service` (2B BE + 2B zero pad in `NFT_REG32_01`).
    #[must_use]
    pub fn encode_concat(&self) -> [u8; 8] {
        let ip = self.ip.octets();
        let port = self.port.to_be_bytes();
        [ip[0], ip[1], ip[2], ip[3], port[0], port[1], 0, 0]
    }

    /// Encode `(ip . ip)` as an 8-byte key for `@hairpin_v4`.
    #[must_use]
    pub fn encode_hairpin_key(ip: Ipv4Addr) -> [u8; 8] {
        let b = ip.octets();
        [b[0], b[1], b[2], b[3], b[0], b[1], b[2], b[3]]
    }
}

/// Desired state of one IPv4 ServicePort.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpec {
    /// Service lookup key.
    pub key: ServiceKey,
    /// Active ready/serving backend endpoints (empty => deterministic reject).
    pub backends: Vec<BackendEndpoint>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum InstalledMode {
    Reject,
    Single(BackendEndpoint),
    Multi {
        chain: String,
        map: String,
        backends: Vec<BackendEndpoint>,
    },
}

impl InstalledMode {
    fn unique_ips(&self) -> BTreeSet<Ipv4Addr> {
        let mut set = BTreeSet::new();
        match self {
            Self::Reject => {}
            Self::Single(ep) => {
                set.insert(ep.ip);
            }
            Self::Multi { backends, .. } => {
                for ep in backends {
                    set.insert(ep.ip);
                }
            }
        }
        set
    }
}

/// Stateful incremental `inet rustkube_proxy` controller.
///
/// Tracks installed services and reference-counted hairpin backend IPs so updates
/// only transmit minimal incremental netlink ops inside a single atomic
/// `NFNL_MSG_BATCH_BEGIN`..`END` transaction — never mutating local state until
/// after `commit()` succeeds.
pub struct ProxyNftController {
    client: NftClient,
    table: String,
    tailscale_iface: String,
    installed: BTreeMap<ServiceKey, InstalledMode>,
    hairpin_ips: BTreeMap<Ipv4Addr, usize>,
    multi_gen: u64,
}

impl ProxyNftController {
    /// Open a `NETLINK_NETFILTER` socket in the current netns and prepare a
    /// controller targeting `inet rustkube_proxy`.
    pub fn open() -> Result<Self, SpikeError> {
        Self::open_with_names(RUSTKUBE_TABLE, TAILSCALE_IFACE)
    }

    /// Open a controller with custom table and Tailscale interface names.
    pub fn open_with_names(
        table: impl Into<String>,
        tailscale_iface: impl Into<String>,
    ) -> Result<Self, SpikeError> {
        let table = table.into();
        let tailscale_iface = tailscale_iface.into();
        validate_nft_name("table", &table)?;
        validate_ifname(&tailscale_iface)?;
        Ok(Self {
            client: NftClient::open()?,
            table,
            tailscale_iface,
            installed: BTreeMap::new(),
            hairpin_ips: BTreeMap::new(),
            multi_gen: 0,
        })
    }

    /// Idempotently bootstrap the private `inet` table, concatenated maps/sets,
    /// base chains, bitwise fwmark `0x4000` masquerade, hairpin masquerade,
    /// 0-endpoint reject, and SYN-only 1280-MTU MSS clamping in a single atomic batch.
    ///
    /// Atomically recreates the owned table (`NEWTABLE` -> `DELTABLE` -> `NEWTABLE`)
    /// so calling `bootstrap()` multiple times or restarting the controller NEVER
    /// duplicates rules, doubles counters, or leaves stale per-service chains behind.
    pub fn bootstrap(&mut self) -> Result<(), SpikeError> {
        let mut batch = NftBatch::new();
        let t = &self.table;

        // Standard atomic table-reset idiom (`table inet T {}; delete table inet T; table inet T { ... }`).
        batch.add_table(NFPROTO_INET, t)?;
        batch.delete_table(NFPROTO_INET, t)?;
        batch.add_table(NFPROTO_INET, t)?;
        Self::queue_bootstrap_sets(&mut batch, t)?;
        Self::queue_bootstrap_chains(&mut batch, t)?;
        self.queue_bootstrap_rules(&mut batch, t)?;
        self.client.commit(batch)?;

        self.installed.clear();
        self.hairpin_ips.clear();
        Ok(())
    }

    fn queue_bootstrap_sets(batch: &mut NftBatch, t: &str) -> Result<(), SpikeError> {
        let specs = [
            SetSpec {
                name: SET_SVC_DNAT_SINGLE_V4.to_owned(),
                flags: NFT_SET_MAP,
                key_type: KEY_TYPE_SVC_V4,
                key_len: 12,
                data_type: Some(DATA_TYPE_ENDPOINT_V4),
                data_len: Some(8),
            },
            SetSpec {
                name: SET_SVC_VMAP_V4.to_owned(),
                flags: NFT_SET_MAP,
                key_type: KEY_TYPE_SVC_V4,
                key_len: 12,
                data_type: Some(NFT_DATA_VERDICT),
                data_len: None,
            },
            SetSpec {
                name: SET_SVC_REJECT_V4.to_owned(),
                flags: 0,
                key_type: KEY_TYPE_SVC_V4,
                key_len: 12,
                data_type: None,
                data_len: None,
            },
            SetSpec {
                name: SET_HAIRPIN_V4.to_owned(),
                flags: 0,
                key_type: KEY_TYPE_HAIRPIN_V4,
                key_len: 8,
                data_type: None,
                data_len: None,
            },
        ];
        for spec in &specs {
            batch.add_set(NFPROTO_INET, t, spec)?;
        }
        Ok(())
    }

    fn queue_bootstrap_chains(batch: &mut NftBatch, t: &str) -> Result<(), SpikeError> {
        let chains = [
            ("prerouting", "nat", NF_INET_PRE_ROUTING, -100),
            ("output", "nat", NF_INET_LOCAL_OUT, -100),
            ("postrouting", "nat", NF_INET_POST_ROUTING, 100),
            ("filter_prerouting", "filter", NF_INET_PRE_ROUTING, 0),
            ("filter_output", "filter", NF_INET_LOCAL_OUT, 0),
            ("mangle_forward", "filter", NF_INET_FORWARD, -150),
        ];
        for (name, chain_type, hooknum, priority) in chains {
            batch.add_base_chain(
                NFPROTO_INET,
                t,
                name,
                BaseChainHook {
                    chain_type,
                    hooknum,
                    priority,
                    policy: NF_ACCEPT,
                },
            )?;
        }
        Ok(())
    }

    fn queue_bootstrap_rules(&self, batch: &mut NftBatch, t: &str) -> Result<(), SpikeError> {
        let vmap_rule = build_vmap_dispatch_rule();
        let single_dnat_rule = build_single_dnat_rule();
        for chain in ["prerouting", "output"] {
            batch.add_rule(NFPROTO_INET, t, chain, &vmap_rule)?;
            batch.add_rule(NFPROTO_INET, t, chain, &single_dnat_rule)?;
        }

        // Hairpin rule first so Pod->ClusterIP->Self increments hairpin counter independently
        // from Tailscale/external fwmark 0x4000 masquerade.
        batch.add_rule(NFPROTO_INET, t, "postrouting", &build_hairpin_masq_rule())?;
        batch.add_rule(NFPROTO_INET, t, "postrouting", &build_fwmark_masq_rule())?;

        let reject_tcp = build_reject_tcp_rule();
        let reject_other = build_reject_icmpx_rule();
        for chain in ["filter_prerouting", "filter_output"] {
            batch.add_rule(NFPROTO_INET, t, chain, &reject_tcp)?;
            batch.add_rule(NFPROTO_INET, t, chain, &reject_other)?;
        }

        batch.add_rule(
            NFPROTO_INET,
            t,
            "mangle_forward",
            &build_mss_clamp_oif_rt_mtu_rule(&self.tailscale_iface)?,
        )?;
        batch.add_rule(
            NFPROTO_INET,
            t,
            "mangle_forward",
            &build_mss_clamp_iif_fixed_rule(&self.tailscale_iface, TAILSCALE_IPV4_MSS)?,
        )?;
        Ok(())
    }

    /// Incrementally upsert one Service without flushing the table or touching
    /// unrelated Services. Returns the number of netlink messages emitted.
    ///
    /// Local state (`installed`, `hairpin_ips`, `multi_gen`) is updated ONLY
    /// after `commit()` returns `Ok(())`.
    pub fn upsert_service(&mut self, spec: &ServiceSpec) -> Result<usize, SpikeError> {
        let mut batch = NftBatch::new();
        let t = &self.table;
        let key_bytes = spec.key.encode_concat().to_vec();

        let prev = self.installed.get(&spec.key);
        let old_ips = prev.map_or_else(BTreeSet::new, InstalledMode::unique_ips);
        let new_ips: BTreeSet<Ipv4Addr> = spec.backends.iter().map(|b| b.ip).collect();

        if let Some(prev_mode) = prev {
            Self::queue_delete_mode(&mut batch, t, &key_bytes, prev_mode)?;
        }

        let next_gen = self.multi_gen.wrapping_add(1);
        let new_mode = Self::queue_install_mode(&mut batch, t, spec, key_bytes, next_gen)?;

        // Refcounted `@hairpin_v4` additions (0 -> 1) and removals (1 -> 0).
        let mut hairpin_adds = Vec::new();
        for &ip in new_ips.difference(&old_ips) {
            if self.hairpin_ips.get(&ip).copied().unwrap_or(0) == 0 {
                hairpin_adds.push(SetElem {
                    key: BackendEndpoint::encode_hairpin_key(ip).to_vec(),
                    data: SetElemData::None,
                });
            }
        }
        let mut hairpin_dels = Vec::new();
        for &ip in old_ips.difference(&new_ips) {
            if self.hairpin_ips.get(&ip).copied().unwrap_or(0) == 1 {
                hairpin_dels.push(BackendEndpoint::encode_hairpin_key(ip).to_vec());
            }
        }
        if !hairpin_adds.is_empty() {
            batch.add_set_elems(NFPROTO_INET, t, SET_HAIRPIN_V4, &hairpin_adds)?;
        }
        if !hairpin_dels.is_empty() {
            batch.delete_set_elems(NFPROTO_INET, t, SET_HAIRPIN_V4, &hairpin_dels)?;
        }

        let op_count = batch.len();
        self.client.commit(batch)?;

        // Commit succeeded: apply local state updates atomically.
        if matches!(new_mode, InstalledMode::Multi { .. }) {
            self.multi_gen = next_gen;
        }
        for &ip in old_ips.difference(&new_ips) {
            self.decrement_hairpin_ref(ip);
        }
        for &ip in new_ips.difference(&old_ips) {
            *self.hairpin_ips.entry(ip).or_insert(0) += 1;
        }
        self.installed.insert(spec.key, new_mode);
        Ok(op_count)
    }

    fn decrement_hairpin_ref(&mut self, ip: Ipv4Addr) {
        if let Some(count) = self.hairpin_ips.get_mut(&ip) {
            if *count <= 1 {
                self.hairpin_ips.remove(&ip);
            } else {
                *count -= 1;
            }
        }
    }

    fn queue_delete_mode(
        batch: &mut NftBatch,
        t: &str,
        key_bytes: &[u8],
        prev: &InstalledMode,
    ) -> Result<(), SpikeError> {
        let keys = [key_bytes.to_vec()];
        match prev {
            InstalledMode::Reject => {
                batch.delete_set_elems(NFPROTO_INET, t, SET_SVC_REJECT_V4, &keys)?;
            }
            InstalledMode::Single(_) => {
                batch.delete_set_elems(NFPROTO_INET, t, SET_SVC_DNAT_SINGLE_V4, &keys)?;
            }
            InstalledMode::Multi { chain, map, .. } => {
                batch.delete_set_elems(NFPROTO_INET, t, SET_SVC_VMAP_V4, &keys)?;
                batch.flush_chain(NFPROTO_INET, t, chain)?;
                batch.delete_chain(NFPROTO_INET, t, chain)?;
                batch.delete_set(NFPROTO_INET, t, map)?;
            }
        }
        Ok(())
    }

    fn queue_install_mode(
        batch: &mut NftBatch,
        t: &str,
        spec: &ServiceSpec,
        key_bytes: Vec<u8>,
        multi_gen: u64,
    ) -> Result<InstalledMode, SpikeError> {
        match spec.backends.as_slice() {
            [] => {
                batch.add_set_elems(
                    NFPROTO_INET,
                    t,
                    SET_SVC_REJECT_V4,
                    &[SetElem {
                        key: key_bytes,
                        data: SetElemData::None,
                    }],
                )?;
                Ok(InstalledMode::Reject)
            }
            [only] => {
                batch.add_set_elems(
                    NFPROTO_INET,
                    t,
                    SET_SVC_DNAT_SINGLE_V4,
                    &[SetElem {
                        key: key_bytes,
                        data: SetElemData::Value(only.encode_concat().to_vec()),
                    }],
                )?;
                Ok(InstalledMode::Single(*only))
            }
            many => {
                let suffix = spec.key.short_id();
                let chain = format!("svc_{suffix}_{multi_gen:x}");
                let map = format!("ep_{suffix}_{multi_gen:x}");
                batch.add_set(
                    NFPROTO_INET,
                    t,
                    &SetSpec {
                        name: map.clone(),
                        flags: NFT_SET_MAP,
                        key_type: TYPE_INTEGER,
                        key_len: 4,
                        data_type: Some(DATA_TYPE_ENDPOINT_V4),
                        data_len: Some(8),
                    },
                )?;
                let mut elems = Vec::with_capacity(many.len());
                for (i, ep) in many.iter().enumerate() {
                    let idx = u32::try_from(i).map_err(|e| {
                        SpikeError::new("upsert_service", format!("backend index exceeds u32: {e}"))
                    })?;
                    elems.push(SetElem {
                        key: idx.to_ne_bytes().to_vec(),
                        data: SetElemData::Value(ep.encode_concat().to_vec()),
                    });
                }
                batch.add_set_elems(NFPROTO_INET, t, &map, &elems)?;
                batch.add_regular_chain(NFPROTO_INET, t, &chain)?;
                let modulus = u32::try_from(many.len()).map_err(|e| {
                    SpikeError::new("upsert_service", format!("backend count exceeds u32: {e}"))
                })?;
                batch.add_rule(
                    NFPROTO_INET,
                    t,
                    &chain,
                    &build_multi_backend_dnat_rule(&map, modulus),
                )?;
                batch.add_set_elems(
                    NFPROTO_INET,
                    t,
                    SET_SVC_VMAP_V4,
                    &[SetElem {
                        key: key_bytes,
                        data: SetElemData::Verdict {
                            code: NFT_GOTO,
                            chain: Some(chain.clone()),
                        },
                    }],
                )?;
                Ok(InstalledMode::Multi {
                    chain,
                    map,
                    backends: many.to_vec(),
                })
            }
        }
    }

    /// Incrementally remove one Service without disturbing any other Service,
    /// pruning any backend IP whose hairpin reference count drops `1 -> 0`.
    ///
    /// Local state is updated ONLY after `commit()` returns `Ok(())`.
    pub fn remove_service(&mut self, key: &ServiceKey) -> Result<usize, SpikeError> {
        let Some(prev) = self.installed.get(key) else {
            return Ok(0);
        };
        let old_ips = prev.unique_ips();
        let mut batch = NftBatch::new();
        let t = &self.table;
        let key_bytes = key.encode_concat().to_vec();
        Self::queue_delete_mode(&mut batch, t, &key_bytes, prev)?;

        let mut hairpin_dels = Vec::new();
        for &ip in &old_ips {
            if self.hairpin_ips.get(&ip).copied().unwrap_or(0) == 1 {
                hairpin_dels.push(BackendEndpoint::encode_hairpin_key(ip).to_vec());
            }
        }
        if !hairpin_dels.is_empty() {
            batch.delete_set_elems(NFPROTO_INET, t, SET_HAIRPIN_V4, &hairpin_dels)?;
        }

        let op_count = batch.len();
        self.client.commit(batch)?;

        // Commit succeeded: update local state.
        self.installed.remove(key);
        for &ip in &old_ips {
            self.decrement_hairpin_ref(ip);
        }
        Ok(op_count)
    }

    /// Returns `true` if `key` is currently tracked as installed.
    #[must_use]
    pub fn has_service(&self, key: &ServiceKey) -> bool {
        self.installed.contains_key(key)
    }

    /// Number of Services currently tracked by this controller.
    #[must_use]
    pub fn installed_service_count(&self) -> usize {
        self.installed.len()
    }

    /// Current `@hairpin_v4` reference count for backend IP `ip`.
    #[must_use]
    pub fn hairpin_refcount(&self, ip: Ipv4Addr) -> usize {
        self.hairpin_ips.get(&ip).copied().unwrap_or(0)
    }

    /// Read live kernel rule counters for `chain` in our table via pure-Rust netlink.
    pub fn chain_counters(&self, chain: &str) -> Result<Vec<RuleCounter>, SpikeError> {
        self.client
            .dump_rule_counters(NFPROTO_INET, &self.table, chain)
    }

    /// List all `inet` tables currently present in this network namespace.
    pub fn list_inet_tables(&self) -> Result<Vec<String>, SpikeError> {
        self.client.list_tables(NFPROTO_INET)
    }

    /// Atomically delete our private `inet rustkube_proxy` table, leaving all
    /// foreign tables (e.g. Tailscale) completely untouched.
    pub fn teardown(mut self) -> Result<(), SpikeError> {
        let mut batch = NftBatch::new();
        batch.delete_table(NFPROTO_INET, &self.table)?;
        self.client.commit(batch)?;
        self.installed.clear();
        self.hairpin_ips.clear();
        Ok(())
    }
}

/// Encode a validated Linux interface name (`1..=15` bytes, no interior NUL or `'/'`)
/// as a 16-byte NUL-padded `IFNAMSIZ` match buffer.
fn encode_ifname16(name: &str) -> Result<Vec<u8>, SpikeError> {
    validate_ifname(name)?;
    let mut out = vec![0u8; 16];
    let bytes = name.as_bytes();
    if let Some(dst) = out.get_mut(..bytes.len()) {
        dst.copy_from_slice(bytes);
    }
    Ok(out)
}

fn push_svc_key_load(exprs: &mut Vec<NftExpr>) {
    // meta nfproto == NFPROTO_IPV4
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_NFPROTO,
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::Cmp {
        sreg: NFT_REG_1,
        op: NFT_CMP_EQ,
        data: vec![NFPROTO_IPV4],
    });
    // ip daddr (offset 16, len 4) -> REG_1 (REG32_00)
    exprs.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_NETWORK_HEADER,
        offset: 16,
        len: 4,
        dreg: NFT_REG_1,
    });
    // meta l4proto -> REG32_01
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_L4PROTO,
        dreg: NFT_REG32_01,
    });
    // th dport (offset 2, len 2) -> REG32_02
    exprs.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_TRANSPORT_HEADER,
        offset: 2,
        len: 2,
        dreg: NFT_REG32_02,
    });
}

fn push_bitwise_or_mark(exprs: &mut Vec<NftExpr>, reg: u32, bits: u32) {
    let (mask, xor) = nft_bitwise_or_params(bits);
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_MARK,
        dreg: reg,
    });
    exprs.push(NftExpr::BitwiseMaskXor {
        sreg: reg,
        dreg: reg,
        len: 4,
        mask: mask.to_ne_bytes().to_vec(),
        xor: xor.to_ne_bytes().to_vec(),
    });
    exprs.push(NftExpr::MetaSet {
        key: NFT_META_MARK,
        sreg: reg,
    });
}

fn push_masked_mark_eq(exprs: &mut Vec<NftExpr>, reg: u32, mask: u32, expected: u32) {
    let (m, x) = nft_bitwise_and_params(mask);
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_MARK,
        dreg: reg,
    });
    exprs.push(NftExpr::BitwiseMaskXor {
        sreg: reg,
        dreg: reg,
        len: 4,
        mask: m.to_ne_bytes().to_vec(),
        xor: x.to_ne_bytes().to_vec(),
    });
    exprs.push(NftExpr::Cmp {
        sreg: reg,
        op: NFT_CMP_EQ,
        data: expected.to_ne_bytes().to_vec(),
    });
}

fn build_vmap_dispatch_rule() -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(8);
    push_svc_key_load(&mut exprs);
    exprs.push(NftExpr::Lookup {
        set: SET_SVC_VMAP_V4.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_VERDICT),
        flags: None,
    });
    exprs
}

fn build_single_dnat_rule() -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(12);
    push_svc_key_load(&mut exprs);
    // Lookup writes backend_ip -> REG_1 (REG32_00) and backend_port -> REG32_01.
    // Non-matching packets stop here without touching meta mark!
    exprs.push(NftExpr::Lookup {
        set: SET_SVC_DNAT_SINGLE_V4.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    // Bitwise-OR RustKube's 0x4000 mark using REG32_02 (preserving Tailscale's 0x40000/0x80000!).
    push_bitwise_or_mark(&mut exprs, NFT_REG32_02, RUSTKUBE_MASQ_MARK);
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Nat {
        nat_type: NFT_NAT_DNAT,
        family: u32::from(NFPROTO_IPV4),
        addr_min_reg: NFT_REG_1,
        proto_min_reg: Some(NFT_REG32_01),
        flags: None,
    });
    exprs
}

fn build_multi_backend_dnat_rule(ep_map_name: &str, modulus: u32) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(10);
    exprs.push(NftExpr::Numgen {
        dreg: NFT_REG_1,
        modulus,
        ng_type: NFT_NG_INCREMENTAL,
        offset: 0,
    });
    exprs.push(NftExpr::Lookup {
        set: ep_map_name.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    push_bitwise_or_mark(&mut exprs, NFT_REG32_02, RUSTKUBE_MASQ_MARK);
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Nat {
        nat_type: NFT_NAT_DNAT,
        family: u32::from(NFPROTO_IPV4),
        addr_min_reg: NFT_REG_1,
        proto_min_reg: Some(NFT_REG32_01),
        flags: None,
    });
    exprs
}

fn build_fwmark_masq_rule() -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(6);
    push_masked_mark_eq(
        &mut exprs,
        NFT_REG_1,
        RUSTKUBE_MASQ_MASK,
        RUSTKUBE_MASQ_MARK,
    );
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Masq { flags: None });
    exprs
}

fn build_hairpin_masq_rule() -> Vec<NftExpr> {
    let (ct_mask, ct_xor) = nft_bitwise_and_params(IPS_DST_NAT);
    vec![
        NftExpr::CtLoad {
            key: NFT_CT_STATUS,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: ct_mask.to_ne_bytes().to_vec(),
            xor: ct_xor.to_ne_bytes().to_vec(),
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_NEQ,
            data: 0u32.to_ne_bytes().to_vec(),
        },
        NftExpr::MetaLoad {
            key: NFT_META_NFPROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![NFPROTO_IPV4],
        },
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset: 12,
            len: 4,
            dreg: NFT_REG_1,
        },
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset: 16,
            len: 4,
            dreg: NFT_REG32_01,
        },
        NftExpr::Lookup {
            set: SET_HAIRPIN_V4.to_owned(),
            sreg: NFT_REG_1,
            dreg: None,
            flags: None,
        },
        NftExpr::Counter,
        NftExpr::Masq { flags: None },
    ]
}

fn build_reject_tcp_rule() -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(10);
    push_svc_key_load(&mut exprs);
    exprs.push(NftExpr::Lookup {
        set: SET_SVC_REJECT_V4.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_L4PROTO,
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::Cmp {
        sreg: NFT_REG_1,
        op: NFT_CMP_EQ,
        data: vec![Protocol::Tcp as u8],
    });
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Reject {
        reject_type: NFT_REJECT_TCP_RST,
        icmp_code: None,
    });
    exprs
}

fn build_reject_icmpx_rule() -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(8);
    push_svc_key_load(&mut exprs);
    exprs.push(NftExpr::Lookup {
        set: SET_SVC_REJECT_V4.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Reject {
        reject_type: NFT_REJECT_ICMPX_UNREACH,
        icmp_code: Some(NFT_REJECT_ICMPX_PORT_UNREACH),
    });
    exprs
}

fn build_mss_clamp_oif_rt_mtu_rule(ifname: &str) -> Result<Vec<NftExpr>, SpikeError> {
    Ok(vec![
        NftExpr::MetaLoad {
            key: NFT_META_OIFNAME,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: encode_ifname16(ifname)?,
        },
        NftExpr::MetaLoad {
            key: NFT_META_L4PROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![Protocol::Tcp as u8],
        },
        // TCP flags at transport offset 13: (flags & (SYN|RST)) == SYN
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_TRANSPORT_HEADER,
            offset: 13,
            len: 1,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 1,
            mask: vec![0x06],
            xor: vec![0x00],
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![0x02],
        },
        NftExpr::Counter,
        NftExpr::RtLoad {
            key: NFT_RT_TCPMSS,
            dreg: NFT_REG_1,
        },
        NftExpr::Byteorder {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            op: NFT_BYTEORDER_HTON,
            len: 2,
            size: 2,
        },
        NftExpr::ExthdrTcpOptSet {
            opt_type: TCPOPT_MAXSEG,
            offset: 2,
            len: 2,
            sreg: NFT_REG_1,
        },
    ])
}

fn build_mss_clamp_iif_fixed_rule(ifname: &str, max_mss: u16) -> Result<Vec<NftExpr>, SpikeError> {
    Ok(vec![
        NftExpr::MetaLoad {
            key: NFT_META_IIFNAME,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: encode_ifname16(ifname)?,
        },
        NftExpr::MetaLoad {
            key: NFT_META_L4PROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![Protocol::Tcp as u8],
        },
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_TRANSPORT_HEADER,
            offset: 13,
            len: 1,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 1,
            mask: vec![0x06],
            xor: vec![0x00],
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![0x02],
        },
        NftExpr::Counter,
        NftExpr::ImmediateValue {
            dreg: NFT_REG_1,
            data: max_mss.to_be_bytes().to_vec(),
        },
        NftExpr::ExthdrTcpOptSet {
            opt_type: TCPOPT_MAXSEG,
            offset: 2,
            len: 2,
            sreg: NFT_REG_1,
        },
    ])
}

/// Install a simulated Tailscale `inet tailscale_sim` table in the current netns
/// (pure-Rust `nfnetlink`, zero `nft` subprocesses) to verify live masked `fwmark`
/// preservation for BOTH upstream Tailscale bits (`0x40000` subnet-router and
/// `0x80000` bypass) alongside RustKube's `0x4000`:
/// * `ts_mangle_pre` (priority `-150`, before RustKube dstnat `-100`): ORs each
///   `(iface, mark_bit)` pair onto packets arriving on `iface`.
/// * `ts_post_verify` (priority `150`, after RustKube srcnat `100`):
///   - Rule 0: `(meta mark & 0x40000) == 0x40000` (subnet mark preserved)
///   - Rule 1: `(meta mark & 0x44000) == 0x44000` (subnet `0x40000` + RustKube `0x4000`)
///   - Rule 2: `(meta mark & 0x80000) == 0x80000` (bypass mark preserved)
///   - Rule 3: `(meta mark & 0x84000) == 0x84000` (bypass `0x80000` + RustKube `0x4000`)
pub fn install_tailscale_sim_table(
    table_name: &str,
    mark_ingress_rules: &[(&str, u32)],
) -> Result<(), SpikeError> {
    validate_nft_name("table", table_name)?;
    let client = NftClient::open()?;
    let mut batch = NftBatch::new();
    batch.add_table(NFPROTO_INET, table_name)?;
    batch.delete_table(NFPROTO_INET, table_name)?;
    batch.add_table(NFPROTO_INET, table_name)?;
    batch.add_base_chain(
        NFPROTO_INET,
        table_name,
        "ts_mangle_pre",
        BaseChainHook {
            chain_type: "filter",
            hooknum: NF_INET_PRE_ROUTING,
            priority: -150,
            policy: NF_ACCEPT,
        },
    )?;
    batch.add_base_chain(
        NFPROTO_INET,
        table_name,
        "ts_post_verify",
        BaseChainHook {
            chain_type: "filter",
            hooknum: NF_INET_POST_ROUTING,
            priority: 150,
            policy: NF_ACCEPT,
        },
    )?;

    for &(iface, mark_bits) in mark_ingress_rules {
        let mut exprs = vec![
            NftExpr::MetaLoad {
                key: NFT_META_IIFNAME,
                dreg: NFT_REG_1,
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: NFT_CMP_EQ,
                data: encode_ifname16(iface)?,
            },
        ];
        push_bitwise_or_mark(&mut exprs, NFT_REG_1, mark_bits);
        exprs.push(NftExpr::Counter);
        batch.add_rule(NFPROTO_INET, table_name, "ts_mangle_pre", &exprs)?;
    }

    let checks = [
        (TAILSCALE_SUBNET_MARK, TAILSCALE_SUBNET_MARK),
        (
            COMBINED_SUBNET_AND_RUSTKUBE_MARK,
            COMBINED_SUBNET_AND_RUSTKUBE_MARK,
        ),
        (TAILSCALE_BYPASS_MARK, TAILSCALE_BYPASS_MARK),
        (
            COMBINED_BYPASS_AND_RUSTKUBE_MARK,
            COMBINED_BYPASS_AND_RUSTKUBE_MARK,
        ),
    ];
    for (mask, expected) in checks {
        let mut rule = Vec::new();
        push_masked_mark_eq(&mut rule, NFT_REG_1, mask, expected);
        rule.push(NftExpr::Counter);
        batch.add_rule(NFPROTO_INET, table_name, "ts_post_verify", &rule)?;
    }

    client.commit(batch)
}

/// Install an in-pod-netns Tailscale Operator proxy DNAT table (`inet ts_pod_proxy`)
/// inside the simulated Tailscale proxy pod netns: rewrites incoming traffic to
/// `listen_ip:listen_port` into ClusterIP `cluster_ip:cluster_port` and masquerades
/// it out `eth0`, mirroring real Tailscale Operator proxy-pod ingress.
pub fn install_proxy_pod_dnat_table(
    listen_ip: Ipv4Addr,
    listen_port: u16,
    proto: Protocol,
    cluster_ip: Ipv4Addr,
    cluster_port: u16,
) -> Result<(), SpikeError> {
    let client = NftClient::open()?;
    let mut batch = NftBatch::new();
    let t = "ts_pod_proxy";
    batch.add_table(NFPROTO_INET, t)?;
    batch.delete_table(NFPROTO_INET, t)?;
    batch.add_table(NFPROTO_INET, t)?;
    batch.add_base_chain(
        NFPROTO_INET,
        t,
        "prerouting",
        BaseChainHook {
            chain_type: "nat",
            hooknum: NF_INET_PRE_ROUTING,
            priority: -100,
            policy: NF_ACCEPT,
        },
    )?;
    batch.add_base_chain(
        NFPROTO_INET,
        t,
        "postrouting",
        BaseChainHook {
            chain_type: "nat",
            hooknum: NF_INET_POST_ROUTING,
            priority: 100,
            policy: NF_ACCEPT,
        },
    )?;

    let mut dnat_exprs = vec![
        NftExpr::MetaLoad {
            key: NFT_META_NFPROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![NFPROTO_IPV4],
        },
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset: 16,
            len: 4,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: listen_ip.octets().to_vec(),
        },
        NftExpr::MetaLoad {
            key: NFT_META_L4PROTO,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![proto as u8],
        },
        NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_TRANSPORT_HEADER,
            offset: 2,
            len: 2,
            dreg: NFT_REG_1,
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: listen_port.to_be_bytes().to_vec(),
        },
    ];
    push_bitwise_or_mark(&mut dnat_exprs, NFT_REG_1, TAILSCALE_SUBNET_MARK);
    dnat_exprs.push(NftExpr::ImmediateValue {
        dreg: NFT_REG_1,
        data: cluster_ip.octets().to_vec(),
    });
    dnat_exprs.push(NftExpr::ImmediateValue {
        dreg: NFT_REG32_01,
        data: cluster_port.to_be_bytes().to_vec(),
    });
    dnat_exprs.push(NftExpr::Counter);
    dnat_exprs.push(NftExpr::Nat {
        nat_type: NFT_NAT_DNAT,
        family: u32::from(NFPROTO_IPV4),
        addr_min_reg: NFT_REG_1,
        proto_min_reg: Some(NFT_REG32_01),
        flags: None,
    });
    batch.add_rule(NFPROTO_INET, t, "prerouting", &dnat_exprs)?;

    // Masquerade DNATed traffic leaving the proxy pod so return replies route back through it.
    let (ct_mask, ct_xor) = nft_bitwise_and_params(IPS_DST_NAT);
    let post_exprs = vec![
        NftExpr::CtLoad {
            key: NFT_CT_STATUS,
            dreg: NFT_REG_1,
        },
        NftExpr::BitwiseMaskXor {
            sreg: NFT_REG_1,
            dreg: NFT_REG_1,
            len: 4,
            mask: ct_mask.to_ne_bytes().to_vec(),
            xor: ct_xor.to_ne_bytes().to_vec(),
        },
        NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_NEQ,
            data: 0u32.to_ne_bytes().to_vec(),
        },
        NftExpr::Counter,
        NftExpr::Masq { flags: None },
    ];
    batch.add_rule(NFPROTO_INET, t, "postrouting", &post_exprs)?;

    client.commit(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concat_key_and_endpoint_bytes_match_linux_nft_debug_netlink() {
        // Cross-checked against `nft --debug=netlink` on Linux 7.0.0-1018-gcp:
        //   element 0a00600a 00000006 00005000 : 0a00f40a 0000901f
        let key = ServiceKey {
            cluster_ip: Ipv4Addr::new(10, 96, 0, 10),
            proto: Protocol::Tcp,
            port: 80,
        };
        assert_eq!(
            key.encode_concat(),
            [10, 96, 0, 10, 6, 0, 0, 0, 0, 80, 0, 0]
        );

        let ep = BackendEndpoint {
            ip: Ipv4Addr::new(10, 244, 0, 10),
            port: 8080,
        };
        assert_eq!(ep.encode_concat(), [10, 244, 0, 10, 0x1f, 0x90, 0, 0]);
        assert_eq!(
            BackendEndpoint::encode_hairpin_key(ep.ip),
            [10, 244, 0, 10, 10, 244, 0, 10]
        );
    }

    #[test]
    fn ifname16_pads_with_nuls_and_rejects_invalid_names() {
        let enc = encode_ifname16("tailscale0").unwrap();
        assert_eq!(enc.len(), 16);
        assert_eq!(&enc[..10], b"tailscale0");
        assert_eq!(&enc[10..], &[0u8; 6]);

        assert!(encode_ifname16("").is_err());
        assert!(encode_ifname16("tailscale0\0bad").is_err());
        assert!(encode_ifname16("1234567890123456").is_err()); // 16 bytes > IFNAMSIZ-1
    }
}
