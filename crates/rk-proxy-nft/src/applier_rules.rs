//! `nf_tables` rule-expression builders for [`super::ProxyNftApplier`].

use super::*;

pub(super) fn push_nfproto_match(exprs: &mut Vec<NftExpr>, family: IpFamily, table_family: u8) {
    if table_family == NFPROTO_IPV4 {
        return;
    }
    let nfproto = match family {
        IpFamily::V4 => NFPROTO_IPV4,
        IpFamily::V6 => NFPROTO_IPV6,
    };
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_NFPROTO,
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::Cmp {
        sreg: NFT_REG_1,
        op: NFT_CMP_EQ,
        data: vec![nfproto],
    });
}

pub(super) fn push_vip_key_load(exprs: &mut Vec<NftExpr>, family: IpFamily, table_family: u8) {
    push_nfproto_match(exprs, family, table_family);
    match family {
        IpFamily::V4 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 16,
                len: 4,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::MetaLoad {
                key: NFT_META_L4PROTO,
                dreg: NFT_REG32_01,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_TRANSPORT_HEADER,
                offset: 2,
                len: 2,
                dreg: NFT_REG32_02,
            });
        }
        IpFamily::V6 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 24,
                len: 16,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::MetaLoad {
                key: NFT_META_L4PROTO,
                dreg: NFT_REG32_04,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_TRANSPORT_HEADER,
                offset: 2,
                len: 2,
                dreg: NFT_REG32_05,
            });
        }
    }
}

fn push_nodeport_addr_and_tailscale_guard(
    exprs: &mut Vec<NftExpr>,
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
) -> Result<(), NftError> {
    if has_explicit_np_addrs {
        // `@nodeport_addrs_v{4,6}` already filters out Tailscale CGNAT/ULA
        // addresses at insertion time, so check it FIRST (short-circuiting
        // non-local packets before the 16-byte `iifname` compare) and skip the
        // redundant CGNAT payload mask.
        let (offset, len, addr_set) = match family {
            IpFamily::V4 => (16, 4, gen_names.nodeport_addrs_v4.as_str()),
            IpFamily::V6 => (24, 16, gen_names.nodeport_addrs_v6.as_str()),
        };
        exprs.push(NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset,
            len,
            dreg: NFT_REG_1,
        });
        exprs.push(NftExpr::Lookup {
            set: addr_set.to_owned(),
            sreg: NFT_REG_1,
            dreg: None,
            flags: None,
        });
        if tailscale.exclude_cgnat_from_nodeport {
            exprs.push(NftExpr::MetaLoad {
                key: NFT_META_IIFNAME,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: NFT_CMP_NEQ,
                data: encode_ifname16(&tailscale.interface)?,
            });
        }
    } else {
        // Exclude Tailscale incoming interface (`iifname != tailscale0`) AND CGNAT/ULA
        // destination addresses from NodePort interception!
        if tailscale.exclude_cgnat_from_nodeport {
            exprs.push(NftExpr::MetaLoad {
                key: NFT_META_IIFNAME,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::Cmp {
                sreg: NFT_REG_1,
                op: NFT_CMP_NEQ,
                data: encode_ifname16(&tailscale.interface)?,
            });
            match family {
                IpFamily::V4 => {
                    exprs.push(NftExpr::PayloadLoad {
                        base: NFT_PAYLOAD_NETWORK_HEADER,
                        offset: 16,
                        len: 4,
                        dreg: NFT_REG_1,
                    });
                    exprs.push(NftExpr::BitwiseMaskXor {
                        sreg: NFT_REG_1,
                        dreg: NFT_REG_1,
                        len: 4,
                        mask: tailscale.cgnat_v4.mask().to_be_bytes().to_vec(),
                        xor: vec![0; 4],
                    });
                    exprs.push(NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: NFT_CMP_NEQ,
                        data: tailscale.cgnat_v4.network().octets().to_vec(),
                    });
                }
                IpFamily::V6 => {
                    exprs.push(NftExpr::PayloadLoad {
                        base: NFT_PAYLOAD_NETWORK_HEADER,
                        offset: 24,
                        len: 16,
                        dreg: NFT_REG_1,
                    });
                    exprs.push(NftExpr::BitwiseMaskXor {
                        sreg: NFT_REG_1,
                        dreg: NFT_REG_1,
                        len: 16,
                        mask: tailscale.cgnat_v6.mask().to_be_bytes().to_vec(),
                        xor: vec![0; 16],
                    });
                    exprs.push(NftExpr::Cmp {
                        sreg: NFT_REG_1,
                        op: NFT_CMP_NEQ,
                        data: tailscale.cgnat_v6.network().octets().to_vec(),
                    });
                }
            }
        }
        // `fib daddr type == RTN_LOCAL` (endian-safe 4-byte host-order `u32` compare).
        exprs.push(NftExpr::Fib {
            dreg: NFT_REG_1,
            result: NFT_FIB_RESULT_ADDRTYPE,
            flags: NFTA_FIB_F_DADDR,
        });
        exprs.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: u32::from(RTN_LOCAL).to_ne_bytes().to_vec(),
        });
    }
    Ok(())
}

fn push_nodeport_key_load(exprs: &mut Vec<NftExpr>) {
    // NodePort lookup key: `meta l4proto . th dport` (8 B in REG_1..REG32_01).
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_L4PROTO,
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_TRANSPORT_HEADER,
        offset: 2,
        len: 2,
        dreg: NFT_REG32_01,
    });
}

pub(super) fn push_nodeport_match_prefix(
    exprs: &mut Vec<NftExpr>,
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
    table_family: u8,
) -> Result<(), NftError> {
    push_nfproto_match(exprs, family, table_family);
    push_nodeport_addr_and_tailscale_guard(
        exprs,
        family,
        gen_names,
        tailscale,
        has_explicit_np_addrs,
    )?;
    push_nodeport_key_load(exprs);
    Ok(())
}

pub(super) fn push_bitwise_or_mark(exprs: &mut Vec<NftExpr>, reg: u32, bits: u32) {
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

pub(super) fn push_masked_mark_eq(exprs: &mut Vec<NftExpr>, reg: u32, mask: u32, expected: u32) {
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

pub(super) fn push_dnat_from_reg1(exprs: &mut Vec<NftExpr>, family: IpFamily, mark: Option<u32>) {
    let (nfproto, proto_reg, mark_reg) = match family {
        IpFamily::V4 => (u32::from(NFPROTO_IPV4), NFT_REG32_01, NFT_REG32_02),
        IpFamily::V6 => (u32::from(NFPROTO_IPV6), NFT_REG32_04, NFT_REG32_05),
    };
    if let Some(bits) = mark {
        push_bitwise_or_mark(exprs, mark_reg, bits);
    }
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Nat {
        nat_type: NFT_NAT_DNAT,
        family: nfproto,
        addr_min_reg: NFT_REG_1,
        proto_min_reg: Some(proto_reg),
        flags: None,
    });
}

pub(super) fn build_vip_vmap_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    table_family: u8,
) -> Vec<NftExpr> {
    let set = match family {
        IpFamily::V4 => gen_names.svc_vmap_v4.as_str(),
        IpFamily::V6 => gen_names.svc_vmap_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(8);
    push_vip_key_load(&mut exprs, family, table_family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_VERDICT),
        flags: None,
    });
    exprs
}

pub(super) fn build_vip_single_dnat_dispatch_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    has_cluster_cidrs: bool,
    table_family: u8,
) -> Vec<NftExpr> {
    if !has_cluster_cidrs {
        return build_vip_single_dnat_rule(family, gen_names, None, table_family);
    }
    let (set, target_chain) = match family {
        IpFamily::V4 => (
            gen_names.svc_dnat_single_v4.as_str(),
            gen_names.dnat_single_v4.as_str(),
        ),
        IpFamily::V6 => (
            gen_names.svc_dnat_single_v6.as_str(),
            gen_names.dnat_single_v6.as_str(),
        ),
    };
    let mut exprs = Vec::with_capacity(8);
    push_vip_key_load(&mut exprs, family, table_family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    exprs.push(NftExpr::ImmediateVerdict {
        code: NFT_GOTO,
        chain: Some(target_chain.to_owned()),
    });
    exprs
}

pub(super) fn build_vip_single_dnat_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    mark: Option<u32>,
    table_family: u8,
) -> Vec<NftExpr> {
    let set = gen_names.single_dnat_set_for(family);
    let mut exprs = Vec::with_capacity(12);
    push_vip_key_load(&mut exprs, family, table_family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    push_dnat_from_reg1(&mut exprs, family, mark);
    exprs
}

/// `meta l4proto tcp ip daddr 127.0.0.0/8 return` (`ip6 daddr ::1`): the
/// userspace proxy's listener takes the connection, not the NodePort rules.
pub(super) fn build_localhost_tcp_return_rule(family: IpFamily, table_family: u8) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(8);
    push_nfproto_match(&mut exprs, family, table_family);
    exprs.push(NftExpr::MetaLoad {
        key: NFT_META_L4PROTO,
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::Cmp {
        sreg: NFT_REG_1,
        op: NFT_CMP_EQ,
        data: vec![Protocol::Tcp.number()],
    });
    let (offset, prefix) = match family {
        IpFamily::V4 => (16, vec![127]),
        IpFamily::V6 => (24, Ipv6Addr::LOCALHOST.octets().to_vec()),
    };
    exprs.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_NETWORK_HEADER,
        offset,
        // 127.0.0.0/8 is the first address byte.
        len: if family == IpFamily::V4 { 1 } else { 16 },
        dreg: NFT_REG_1,
    });
    exprs.push(NftExpr::Cmp {
        sreg: NFT_REG_1,
        op: NFT_CMP_EQ,
        data: prefix,
    });
    exprs.push(NftExpr::ImmediateVerdict {
        code: NFT_RETURN,
        chain: None,
    });
    exprs
}

pub(super) fn build_nodeport_vmap_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
    table_family: u8,
) -> Result<Vec<NftExpr>, NftError> {
    let set = match family {
        IpFamily::V4 => gen_names.nodeport_vmap_v4.as_str(),
        IpFamily::V6 => gen_names.nodeport_vmap_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(16);
    push_nodeport_match_prefix(
        &mut exprs,
        family,
        gen_names,
        tailscale,
        has_explicit_np_addrs,
        table_family,
    )?;
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_VERDICT),
        flags: None,
    });
    Ok(exprs)
}

pub(super) fn build_affinity_lookup_dnat_rule(
    family: IpFamily,
    aff_map: &str,
    valid_ep_set: &str,
    timeout_ms: u64,
    mark: Option<u32>,
) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(12);
    let (offset, len, key_reg) = match family {
        IpFamily::V4 => (12, 4, NFT_REG_2),
        IpFamily::V6 => (8, 16, NFT_REG32_05),
    };
    // 1. Load client source IP into `key_reg` (non-overlapping with backend in `REG_1`).
    exprs.push(NftExpr::PayloadLoad {
        base: NFT_PAYLOAD_NETWORK_HEADER,
        offset,
        len,
        dreg: key_reg,
    });
    // 2. Look up sticky backend `(ip . port)` in stable `@aff_<short_id>` -> `REG_1`.
    exprs.push(NftExpr::Lookup {
        set: aff_map.to_owned(),
        sreg: key_reg,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    // 3. Verify sticky backend is still an active endpoint in `@epv_<suffix>` (stale
    //    entries fail here and fall through to Rule 2 to pick & record a healthy backend!).
    exprs.push(NftExpr::Lookup {
        set: valid_ep_set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    // 4. Refresh sticky entry timeout on hit before DNAT!
    exprs.push(NftExpr::Dynset {
        set: aff_map.to_owned(),
        op: NFT_DYNSET_OP_UPDATE,
        sreg_key: key_reg,
        sreg_data: Some(NFT_REG_1),
        timeout_ms: Some(timeout_ms),
    });
    push_dnat_from_reg1(&mut exprs, family, mark);
    exprs
}

fn push_affinity_update(
    exprs: &mut Vec<NftExpr>,
    family: IpFamily,
    affinity_update: Option<(&str, u64)>,
) {
    if let Some((aff_map, timeout_ms)) = affinity_update {
        let (offset, len, key_reg) = match family {
            IpFamily::V4 => (12, 4, NFT_REG_2),
            IpFamily::V6 => (8, 16, NFT_REG32_05),
        };
        exprs.push(NftExpr::PayloadLoad {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset,
            len,
            dreg: key_reg,
        });
        exprs.push(NftExpr::Dynset {
            set: aff_map.to_owned(),
            op: NFT_DYNSET_OP_UPDATE,
            sreg_key: key_reg,
            sreg_data: Some(NFT_REG_1),
            timeout_ms: Some(timeout_ms),
        });
    }
}

/// Direct constant-endpoint DNAT rule used when `CONFIG_NFT_NUMGEN` is absent,
/// avoiding both `ep_<suffix>` kernel map allocation and a per-connection hash
/// lookup for constant key `0`.
pub(super) fn build_const_dnat_rule(
    family: IpFamily,
    endpoint: BackendEndpoint,
    mark: Option<u32>,
    affinity_update: Option<(&str, u64)>,
) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(12);
    let encoded = encode_endpoint(endpoint);
    match family {
        // IPv4 endpoint is 8 B (addr + port), fitting directly in `NFT_REG_1` (16 B).
        IpFamily::V4 => {
            exprs.push(NftExpr::ImmediateValue {
                dreg: NFT_REG_1,
                data: encoded,
            });
        }
        // IPv6 endpoint is 20 B (> 16 B `NFT_REG_SIZE`): split across `NFT_REG_1`
        // (16 B address) + `NFT_REG32_04` (4 B padded port).
        IpFamily::V6 => {
            if let (Some(addr), Some(port)) = (encoded.get(..16), encoded.get(16..20)) {
                exprs.push(NftExpr::ImmediateValue {
                    dreg: NFT_REG_1,
                    data: addr.to_vec(),
                });
                exprs.push(NftExpr::ImmediateValue {
                    dreg: NFT_REG32_04,
                    data: port.to_vec(),
                });
            }
        }
    }
    push_affinity_update(&mut exprs, family, affinity_update);
    push_dnat_from_reg1(&mut exprs, family, mark);
    exprs
}

pub(super) fn build_multi_dnat_rule(
    family: IpFamily,
    ep_map: &str,
    modulus: u32,
    mark: Option<u32>,
    affinity_update: Option<(&str, u64)>,
) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(12);
    if modulus <= 1 {
        exprs.push(NftExpr::ImmediateValue {
            dreg: NFT_REG_1,
            data: 0u32.to_ne_bytes().to_vec(),
        });
    } else {
        exprs.push(NftExpr::Numgen {
            dreg: NFT_REG_1,
            modulus,
            ng_type: NFT_NG_INCREMENTAL,
            offset: 0,
        });
    }
    exprs.push(NftExpr::Lookup {
        set: ep_map.to_owned(),
        sreg: NFT_REG_1,
        dreg: Some(NFT_REG_1),
        flags: None,
    });
    push_affinity_update(&mut exprs, family, affinity_update);
    push_dnat_from_reg1(&mut exprs, family, mark);
    exprs
}

pub(super) fn build_saddr_cidr_match_exprs(
    family: IpFamily,
    cidr: IpCidr,
    op: u32,
) -> Option<Vec<NftExpr>> {
    match (family, cidr) {
        (IpFamily::V4, IpCidr::V4(c)) => Some(vec![
            NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 12,
                len: 4,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 4,
                mask: c.mask().to_be_bytes().to_vec(),
                xor: vec![0; 4],
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op,
                data: c.network().octets().to_vec(),
            },
        ]),
        (IpFamily::V6, IpCidr::V6(c)) => Some(vec![
            NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 8,
                len: 16,
                dreg: NFT_REG_1,
            },
            NftExpr::BitwiseMaskXor {
                sreg: NFT_REG_1,
                dreg: NFT_REG_1,
                len: 16,
                mask: c.mask().to_be_bytes().to_vec(),
                xor: vec![0; 16],
            },
            NftExpr::Cmp {
                sreg: NFT_REG_1,
                op,
                data: c.network().octets().to_vec(),
            },
        ]),
        _ => None,
    }
}

/// Emits union-semantics `loadBalancerSourceRanges` allowlist rules inside `fw_chain`:
/// * Any packet matching ANY allowed CIDR executes `NFT_GOTO target_dnat_chain`.
/// * Any packet matching NONE falls to the final rule and is explicitly DROPPED (`NF_DROP`).
pub(super) fn queue_source_range_allowlist_rules(
    ops: &mut Vec<NftOp>,
    table_family: u8,
    table: &str,
    fw_chain: &str,
    target_dnat_chain: &str,
    family: IpFamily,
    source_ranges: &[IpCidr],
) {
    for &cidr in source_ranges {
        if let Some(mut exprs) = build_saddr_cidr_match_exprs(family, cidr, NFT_CMP_EQ) {
            exprs.push(NftExpr::ImmediateVerdict {
                code: NFT_GOTO,
                chain: Some(target_dnat_chain.to_owned()),
            });
            ops.push(NftOp::AddRule {
                family: table_family,
                table: table.to_owned(),
                chain: fw_chain.to_owned(),
                exprs,
            });
        }
    }
    ops.push(NftOp::AddRule {
        family: table_family,
        table: table.to_owned(),
        chain: fw_chain.to_owned(),
        exprs: vec![
            NftExpr::Counter,
            NftExpr::ImmediateVerdict {
                code: NF_DROP,
                chain: None,
            },
        ],
    });
}

pub(super) fn build_fwmark_masq_rule(mark: u32) -> Vec<NftExpr> {
    let mut exprs = Vec::with_capacity(6);
    push_masked_mark_eq(&mut exprs, NFT_REG_1, mark, mark);
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Masq { flags: None });
    exprs
}

pub(super) fn build_hairpin_masq_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    table_family: u8,
) -> Vec<NftExpr> {
    let (ct_mask, ct_xor) = nft_bitwise_and_params(IPS_DST_NAT);
    let mut exprs = vec![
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
    ];
    push_nfproto_match(&mut exprs, family, table_family);
    match family {
        IpFamily::V4 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 12,
                len: 4,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 16,
                len: 4,
                dreg: NFT_REG32_01,
            });
            exprs.push(NftExpr::Lookup {
                set: gen_names.hairpin_v4.clone(),
                sreg: NFT_REG_1,
                dreg: None,
                flags: None,
            });
        }
        IpFamily::V6 => {
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 8,
                len: 16,
                dreg: NFT_REG_1,
            });
            exprs.push(NftExpr::PayloadLoad {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 24,
                len: 16,
                dreg: NFT_REG_2,
            });
            exprs.push(NftExpr::Lookup {
                set: gen_names.hairpin_v6.clone(),
                sreg: NFT_REG_1,
                dreg: None,
                flags: None,
            });
        }
    }
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::Masq { flags: None });
    exprs
}

pub(super) fn build_vip_drop_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    table_family: u8,
) -> Vec<NftExpr> {
    let set = match family {
        IpFamily::V4 => gen_names.svc_drop_v4.as_str(),
        IpFamily::V6 => gen_names.svc_drop_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(10);
    push_vip_key_load(&mut exprs, family, table_family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::ImmediateVerdict {
        code: NF_DROP,
        chain: None,
    });
    exprs
}

pub(super) fn build_nodeport_drop_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
    table_family: u8,
) -> Result<Vec<NftExpr>, NftError> {
    let set = match family {
        IpFamily::V4 => gen_names.nodeport_drop_v4.as_str(),
        IpFamily::V6 => gen_names.nodeport_drop_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(16);
    // Match the (usually empty) drop set FIRST so non-NodePort packets
    // short-circuit in a single hash lookup before `fib` / `@nodeport_addrs` / `iifname`.
    push_nfproto_match(&mut exprs, family, table_family);
    push_nodeport_key_load(&mut exprs);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    push_nodeport_addr_and_tailscale_guard(
        &mut exprs,
        family,
        gen_names,
        tailscale,
        has_explicit_np_addrs,
    )?;
    exprs.push(NftExpr::Counter);
    exprs.push(NftExpr::ImmediateVerdict {
        code: NF_DROP,
        chain: None,
    });
    Ok(exprs)
}

pub(super) fn build_vip_reject_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tcp_only: bool,
    caps: NftCapabilities,
) -> Vec<NftExpr> {
    let set = match family {
        IpFamily::V4 => gen_names.svc_reject_v4.as_str(),
        IpFamily::V6 => gen_names.svc_reject_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(10);
    push_vip_key_load(&mut exprs, family, caps.table_family);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    push_reject_tail(&mut exprs, tcp_only, caps);
    exprs
}

pub(super) fn build_nodeport_reject_rule(
    family: IpFamily,
    gen_names: &GenerationNames,
    tailscale: &TailscaleConfig,
    has_explicit_np_addrs: bool,
    tcp_only: bool,
    caps: NftCapabilities,
) -> Result<Vec<NftExpr>, NftError> {
    let set = match family {
        IpFamily::V4 => gen_names.nodeport_reject_v4.as_str(),
        IpFamily::V6 => gen_names.nodeport_reject_v6.as_str(),
    };
    let mut exprs = Vec::with_capacity(16);
    // Match the (usually empty) reject set FIRST so non-NodePort packets
    // short-circuit in a single hash lookup before `fib` / `@nodeport_addrs` / `iifname`.
    push_nfproto_match(&mut exprs, family, caps.table_family);
    push_nodeport_key_load(&mut exprs);
    exprs.push(NftExpr::Lookup {
        set: set.to_owned(),
        sreg: NFT_REG_1,
        dreg: None,
        flags: None,
    });
    push_nodeport_addr_and_tailscale_guard(
        &mut exprs,
        family,
        gen_names,
        tailscale,
        has_explicit_np_addrs,
    )?;
    push_reject_tail(&mut exprs, tcp_only, caps);
    Ok(exprs)
}

pub(super) fn push_reject_tail(exprs: &mut Vec<NftExpr>, tcp_only: bool, caps: NftCapabilities) {
    if !caps.reject {
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::ImmediateVerdict {
            code: NF_DROP,
            chain: None,
        });
        return;
    }
    if tcp_only {
        exprs.push(NftExpr::MetaLoad {
            key: NFT_META_L4PROTO,
            dreg: NFT_REG_1,
        });
        exprs.push(NftExpr::Cmp {
            sreg: NFT_REG_1,
            op: NFT_CMP_EQ,
            data: vec![Protocol::Tcp.number()],
        });
        exprs.push(NftExpr::Counter);
        exprs.push(NftExpr::Reject {
            reject_type: NFT_REJECT_TCP_RST,
            icmp_code: None,
        });
    } else {
        exprs.push(NftExpr::Counter);
        if caps.table_family == NFPROTO_IPV4 {
            exprs.push(NftExpr::Reject {
                reject_type: NFT_REJECT_ICMP_UNREACH,
                icmp_code: Some(ICMP_PORT_UNREACH),
            });
        } else {
            exprs.push(NftExpr::Reject {
                reject_type: NFT_REJECT_ICMPX_UNREACH,
                icmp_code: Some(NFT_REJECT_ICMPX_PORT_UNREACH),
            });
        }
    }
}

pub(super) fn build_mss_clamp_oif_rt_mtu_rule(ifname: &str) -> Result<Vec<NftExpr>, NftError> {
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
            data: vec![Protocol::Tcp.number()],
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

pub(super) fn build_mss_clamp_iif_fixed_rule(
    ifname: &str,
    family: IpFamily,
    max_mss: u16,
    table_family: u8,
) -> Result<Vec<NftExpr>, NftError> {
    let mut exprs = Vec::with_capacity(12);
    push_nfproto_match(&mut exprs, family, table_family);
    exprs.extend([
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
            data: vec![Protocol::Tcp.number()],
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
    ]);
    Ok(exprs)
}
