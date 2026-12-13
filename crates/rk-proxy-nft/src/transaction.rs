//! High-level transactional `nf_tables` IR (`NftOp`, `NftTransaction`) and
//! encoder bridging [`crate::applier`] with both [`crate::NetlinkNftBackend`]
//! and [`crate::FakeNftBackend`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use rk_proxy_model::{BackendEndpoint, DispatchKey, IpFamily, Protocol};

use crate::error::{NftError, NftErrorKind};
use crate::wire::{
    BaseChainHook, FinalizedBatch, MAX_SET_ELEM_LIST_BYTES, MAX_SET_ELEMS_PER_MSG,
    NFNL_BATCH_END_LEN, NFPROTO_INET, NftBatch, NftExpr, SetElem, SetSpec, SmallKey,
};

/// Default private `nf_tables` table name owned exclusively by `rk-proxy`.
pub const RUSTKUBE_TABLE: &str = "rustkube_proxy";

/// Tailscale-disjoint `nf_tables` base-chain priorities (deterministic ordering
/// independent of table/chain registration order vs Tailscale's `-100` / `100` NAT hooks).
///
/// * `mangle_forward = -150`: SYN-only TCP MSS clamp on `tailscale0`.
/// * `prerouting / output = -110`: dstnat, deterministically offset from Tailscale's `-100`.
/// * `filter_prerouting / filter_output = 0`: 0-endpoint REJECT / Local DROP.
/// * `postrouting = 110`: hairpin & scoped `0x4000` masquerade, deterministically offset from
///   Tailscale's `100` (and strictly `< 150`).
pub const PRIO_MANGLE_FORWARD: i32 = -150;
/// Destination NAT base-chain priority (`-110`, disjoint from Tailscale's `-100`).
pub const PRIO_DSTNAT: i32 = -110;
/// Filter base-chain priority (`0`).
pub const PRIO_FILTER: i32 = 0;
/// Source NAT base-chain priority (`110`, disjoint from Tailscale's `100` and `< 150`).
pub const PRIO_SRCNAT: i32 = 110;

/// Single atomic operation inside an [`NftTransaction`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NftOp {
    /// `NFT_MSG_NEWTABLE`.
    AddTable {
        /// Netfilter family (`NFPROTO_INET`).
        family: u8,
        /// Table name.
        name: String,
    },
    /// R4 P1-3: exclusive `NFT_MSG_NEWTABLE` (`NLM_F_CREATE | NLM_F_EXCL`)
    /// carrying the creating applier's owner marker as `NFTA_TABLE_USERDATA`
    /// ([`crate::NftBatch::create_table_exclusive`]).
    CreateTableExclusive {
        /// Netfilter family (`NFPROTO_INET`).
        family: u8,
        /// Table name.
        name: String,
        /// Per-instance owner marker (`1..=NFT_USERDATA_MAXLEN` bytes).
        owner: Vec<u8>,
    },
    /// `NFT_MSG_DELTABLE`.
    DeleteTable {
        /// Netfilter family (`NFPROTO_INET`).
        family: u8,
        /// Table name.
        name: String,
    },
    /// `NFT_MSG_NEWCHAIN` (hooked base chain).
    AddBaseChain {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: String,
        /// Chain name.
        name: String,
        /// Hook parameters.
        hook: BaseChainHook,
    },
    /// `NFT_MSG_NEWCHAIN` (regular jump/goto target chain).
    AddRegularChain {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Chain name.
        name: String,
    },
    /// `NFT_MSG_DELCHAIN`.
    DeleteChain {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Chain name.
        name: String,
    },
    /// `NFT_MSG_DELRULE` (flush all rules in `chain`).
    FlushChain {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Chain name.
        chain: String,
    },
    /// `NFT_MSG_NEWSET`.
    AddSet {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Set/map specification.
        spec: SetSpec,
    },
    /// `NFT_MSG_DELSET`.
    DeleteSet {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Set/map name.
        name: String,
    },
    /// `NFT_MSG_NEWSETELEM`.
    AddSetElems {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Set/map name.
        set: String,
        /// Elements to insert or replace.
        elems: Vec<SetElem>,
    },
    /// `NFT_MSG_DELSETELEM`.
    DeleteSetElems {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Set/map name.
        set: String,
        /// Keys to delete.
        keys: Vec<SmallKey>,
    },
    /// `NFT_MSG_DELSETELEM` without element list (flushes all elements from `set` in place).
    FlushSet {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: Arc<str>,
        /// Set/map name.
        set: String,
    },
    /// `NFT_MSG_NEWRULE`.
    AddRule {
        /// Netfilter family.
        family: u8,
        /// Table name.
        table: String,
        /// Chain name.
        chain: String,
        /// Ordered rule expressions.
        exprs: Vec<NftExpr>,
    },
}

/// Ordered sequence of [`NftOp`]s committed inside one atomic `NFNL_MSG_BATCH_BEGIN..END`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NftTransaction {
    /// Operations executed in order inside one kernel transaction.
    pub ops: Vec<NftOp>,
}

impl NftTransaction {
    /// Creates an empty transaction.
    #[must_use]
    pub fn new() -> Self {
        Self { ops: Vec::new() }
    }

    /// Returns `true` when the transaction contains zero operations.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Number of netlink operations in this transaction.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Appends one [`NftOp`].
    pub fn push(&mut self, op: NftOp) {
        self.ops.push(op);
    }

    /// Counts total set elements added and removed across this transaction.
    #[must_use]
    pub fn element_counts(&self) -> (usize, usize) {
        let mut added = 0usize;
        let mut removed = 0usize;
        for op in &self.ops {
            match op {
                NftOp::AddSetElems { elems, .. } => added += elems.len(),
                NftOp::DeleteSetElems { keys, .. } => removed += keys.len(),
                _ => {}
            }
        }
        (added, removed)
    }

    /// Encodes this transaction into a finalized `NETLINK_NETFILTER` wire batch.
    pub fn encode(&self, expected_genid: Option<u32>) -> Result<FinalizedBatch, NftError> {
        let mut batch = NftBatch::with_expected_genid(expected_genid);
        for op in &self.ops {
            encode_op_into_batch(&mut batch, op)?;
        }
        batch.finalize()
    }
}

pub(crate) fn encode_op_into_batch(batch: &mut NftBatch, op: &NftOp) -> Result<(), NftError> {
    match op {
        NftOp::AddTable { family, name } => {
            batch.add_table(*family, name)?;
        }
        NftOp::CreateTableExclusive {
            family,
            name,
            owner,
        } => {
            batch.create_table_exclusive(*family, name, owner)?;
        }
        NftOp::DeleteTable { family, name } => {
            batch.delete_table(*family, name)?;
        }
        NftOp::AddBaseChain {
            family,
            table,
            name,
            hook,
        } => {
            batch.add_base_chain(*family, table, name, hook)?;
        }
        NftOp::AddRegularChain {
            family,
            table,
            name,
        } => {
            batch.add_regular_chain(*family, table, name)?;
        }
        NftOp::DeleteChain {
            family,
            table,
            name,
        } => {
            batch.delete_chain(*family, table, name)?;
        }
        NftOp::FlushChain {
            family,
            table,
            chain,
        } => {
            batch.flush_chain(*family, table, chain)?;
        }
        NftOp::AddSet {
            family,
            table,
            spec,
        } => {
            batch.add_set(*family, table, spec)?;
        }
        NftOp::DeleteSet {
            family,
            table,
            name,
        } => {
            batch.delete_set(*family, table, name)?;
        }
        NftOp::AddSetElems {
            family,
            table,
            set,
            elems,
        } => {
            batch.add_set_elems(*family, table, set, elems)?;
        }
        NftOp::DeleteSetElems {
            family,
            table,
            set,
            keys,
        } => {
            batch.delete_set_elems(*family, table, set, keys)?;
        }
        NftOp::FlushSet { family, table, set } => {
            batch.flush_set(*family, table, set)?;
        }
        NftOp::AddRule {
            family,
            table,
            chain,
            exprs,
        } => {
            batch.add_rule(*family, table, chain, exprs)?;
        }
    }
    Ok(())
}

/// Atomic group of [`NftOp`]s that MUST be committed together inside a single
/// `NFNL_MSG_BATCH_BEGIN..END` datagram (never split across two datagrams).
///
/// Used by incremental cutover so each Service VIP's `DeleteSetElems(old)` and
/// `AddSetElems(new)` execute in the exact same atomic kernel transaction.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CutoverGroup {
    /// Ordered operations committed together in one datagram.
    pub ops: Vec<NftOp>,
}

impl CutoverGroup {
    /// Creates a new [`CutoverGroup`] from an operation list.
    #[must_use]
    pub fn new(ops: Vec<NftOp>) -> Self {
        Self { ops }
    }

    /// Returns `true` when the group contains no operations.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// Splits an [`NftOp`] list into one or more self-contained [`NftTransaction`] batches,
/// each encoding cleanly to a complete `NFNL_MSG_BATCH_BEGIN..END` datagram within
/// `max_datagram_bytes`.
///
/// Oversized `AddSetElems` / `DeleteSetElems` operations are pre-chunked so every
/// individual netlink message stays within `MAX_SET_ELEMS_PER_MSG` /
/// `MAX_SET_ELEM_LIST_BYTES` and every resulting batch fits within `max_datagram_bytes`.
pub fn pack_ops_into_batches(
    ops: Vec<NftOp>,
    max_datagram_bytes: usize,
) -> Result<Vec<NftTransaction>, NftError> {
    if ops.is_empty() {
        return Ok(Vec::new());
    }
    let limit = max_datagram_bytes;
    let elem_byte_cap = limit.saturating_sub(512).clamp(64, MAX_SET_ELEM_LIST_BYTES);

    let mut normalized = Vec::with_capacity(ops.len());
    normalize_ops_into(ops, elem_byte_cap, &mut normalized);
    // Every normalized op is its own unit: pack straight from the flat list instead
    // of wrapping each op in a one-element `CutoverGroup` Vec.
    let units = normalized.len();
    pack_groups_raw(normalized, core::iter::repeat_n(1, units), limit)
}

/// Packs atomic [`CutoverGroup`] units into complete `NFNL_MSG_BATCH_BEGIN..END`
/// datagrams within `max_datagram_bytes` WITHOUT EVER splitting a [`CutoverGroup`]
/// across two datagrams.
///
/// Single-op groups containing huge element lists (e.g. bulk hairpin adds) are
/// safely pre-chunked; multi-op atomic cutover groups (e.g. `DeleteSetElems(old)` +
/// `AddSetElems(new)` for one Service VIP) are kept strictly indivisible and rejected
/// with [`NftErrorKind::InvalidInput`] if any single group exceeds `max_datagram_bytes`.
pub fn pack_op_groups_into_batches(
    groups: Vec<CutoverGroup>,
    max_datagram_bytes: usize,
) -> Result<Vec<NftTransaction>, NftError> {
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let limit = max_datagram_bytes;
    let elem_byte_cap = limit.saturating_sub(512).clamp(64, MAX_SET_ELEM_LIST_BYTES);

    // Flatten into one op list plus per-unit op counts for the shared slice packer.
    let mut flat = Vec::with_capacity(groups.iter().map(|g| g.ops.len()).sum());
    let mut unit_lens = Vec::with_capacity(groups.len());
    for group in groups {
        if group.ops.is_empty() {
            continue;
        }
        let single = group.ops.len() == 1;
        let before = flat.len();
        normalize_ops_into(group.ops, elem_byte_cap, &mut flat);
        let added = flat.len().saturating_sub(before);
        if single {
            // Single-op group (e.g. bulk hairpin set update): safe to split across batches
            // if the element list alone exceeds one datagram.
            unit_lens.extend(core::iter::repeat_n(1, added));
        } else if added != 0 {
            // Multi-op atomic group (e.g. DeleteSetElems(old) + AddSetElems(new)):
            // keep all ops strictly together in ONE indivisible unit!
            unit_lens.push(added);
        }
    }
    pack_groups_raw(flat, unit_lens, limit)
}

/// Returns `Ok(true)` when `ops` normalize to at least one operation and their
/// combined wire batch fits in a single `NFNL_MSG_BATCH_BEGIN..END` datagram
/// within `max_datagram_bytes`, without cloning any ops or set elements.
pub(crate) fn fits_in_single_batch<'a>(
    ops: impl IntoIterator<Item = &'a NftOp>,
    max_datagram_bytes: usize,
) -> Result<bool, NftError> {
    let limit = max_datagram_bytes;
    let elem_byte_cap = limit.saturating_sub(512).clamp(64, MAX_SET_ELEM_LIST_BYTES);
    let mut probe = NftBatch::unlabelled_probe(Some(0));
    let begin_len = probe.byte_len();
    let mut total_wire_len = begin_len;
    let mut any_op = false;

    for op in ops {
        match op {
            NftOp::AddSetElems {
                family,
                table,
                set,
                elems,
            } => {
                let mut rest = elems.as_slice();
                while let Some((chunk, tail)) =
                    rest.split_at_checked(chunk_len(rest, estimate_set_elem_bytes, elem_byte_cap))
                {
                    if chunk.is_empty() {
                        break;
                    }
                    any_op = true;
                    probe.reset_for_reuse();
                    probe.add_set_elems(*family, table, set, chunk)?;
                    let op_bytes = probe.byte_len().saturating_sub(begin_len);
                    total_wire_len = total_wire_len.saturating_add(op_bytes);
                    if total_wire_len.saturating_add(NFNL_BATCH_END_LEN) > limit {
                        return Ok(false);
                    }
                    rest = tail;
                }
            }
            NftOp::DeleteSetElems {
                family,
                table,
                set,
                keys,
            } => {
                let mut rest = keys.as_slice();
                while let Some((chunk, tail)) =
                    rest.split_at_checked(chunk_len(rest, estimate_set_key_bytes, elem_byte_cap))
                {
                    if chunk.is_empty() {
                        break;
                    }
                    any_op = true;
                    probe.reset_for_reuse();
                    probe.delete_set_elems(*family, table, set, chunk)?;
                    let op_bytes = probe.byte_len().saturating_sub(begin_len);
                    total_wire_len = total_wire_len.saturating_add(op_bytes);
                    if total_wire_len.saturating_add(NFNL_BATCH_END_LEN) > limit {
                        return Ok(false);
                    }
                    rest = tail;
                }
            }
            other => {
                any_op = true;
                probe.reset_for_reuse();
                encode_op_into_batch(&mut probe, other)?;
                let op_bytes = probe.byte_len().saturating_sub(begin_len);
                total_wire_len = total_wire_len.saturating_add(op_bytes);
                if total_wire_len.saturating_add(NFNL_BATCH_END_LEN) > limit {
                    return Ok(false);
                }
            }
        }
    }
    Ok(any_op)
}

/// Normalizes `ops` in place (moving without cloning) into a single [`NftTransaction`].
///
/// Caller must have already verified with [`fits_in_single_batch`] that the
/// normalized ops fit inside one datagram.
pub(crate) fn normalize_ops_into_single_txn(
    ops: Vec<NftOp>,
    max_datagram_bytes: usize,
) -> NftTransaction {
    let elem_byte_cap = max_datagram_bytes
        .saturating_sub(512)
        .clamp(64, MAX_SET_ELEM_LIST_BYTES);
    let mut normalized = Vec::with_capacity(ops.len());
    normalize_ops_into(ops, elem_byte_cap, &mut normalized);
    NftTransaction { ops: normalized }
}

/// Appends `ops` to `out` in order, dropping empty element lists and splitting every
/// `AddSetElems` / `DeleteSetElems` whose list exceeds one message (see [`chunk_len`]).
fn normalize_ops_into(ops: Vec<NftOp>, elem_byte_cap: usize, out: &mut Vec<NftOp>) {
    for op in ops {
        normalize_op_into(op, elem_byte_cap, out);
    }
}

/// Owned single-op normalization. A list that fits one message is passed through
/// unchanged (no rebuild); a longer list is moved into exactly-sized chunks, and only
/// the non-final chunks need their own `table` / `set` clones (every emitted op owns
/// its names), the final chunk takes the originals.
fn normalize_op_into(op: NftOp, elem_byte_cap: usize, out: &mut Vec<NftOp>) {
    match op {
        NftOp::AddSetElems {
            family,
            table,
            set,
            elems,
        } => {
            let mut n = chunk_len(&elems, estimate_set_elem_bytes, elem_byte_cap);
            if n == elems.len() {
                if n != 0 {
                    out.push(NftOp::AddSetElems {
                        family,
                        table,
                        set,
                        elems,
                    });
                }
                return;
            }
            let mut rest = elems.into_iter();
            loop {
                let chunk: Vec<SetElem> = rest.by_ref().take(n).collect();
                n = chunk_len(rest.as_slice(), estimate_set_elem_bytes, elem_byte_cap);
                if n == 0 {
                    out.push(NftOp::AddSetElems {
                        family,
                        table,
                        set,
                        elems: chunk,
                    });
                    return;
                }
                out.push(NftOp::AddSetElems {
                    family,
                    table: table.clone(),
                    set: set.clone(),
                    elems: chunk,
                });
            }
        }
        NftOp::DeleteSetElems {
            family,
            table,
            set,
            keys,
        } => {
            let mut n = chunk_len(&keys, estimate_set_key_bytes, elem_byte_cap);
            if n == keys.len() {
                if n != 0 {
                    out.push(NftOp::DeleteSetElems {
                        family,
                        table,
                        set,
                        keys,
                    });
                }
                return;
            }
            let mut rest = keys.into_iter();
            loop {
                let chunk: Vec<SmallKey> = rest.by_ref().take(n).collect();
                n = chunk_len(rest.as_slice(), estimate_set_key_bytes, elem_byte_cap);
                if n == 0 {
                    out.push(NftOp::DeleteSetElems {
                        family,
                        table,
                        set,
                        keys: chunk,
                    });
                    return;
                }
                out.push(NftOp::DeleteSetElems {
                    family,
                    table: table.clone(),
                    set: set.clone(),
                    keys: chunk,
                });
            }
        }
        other => out.push(other),
    }
}

/// Number of leading `items` that form the next `NFT_MSG_*SETELEM` chunk: at most
/// `MAX_SET_ELEMS_PER_MSG` items whose summed estimate stays within `elem_byte_cap`,
/// but always at least one item when `items` is non-empty (`0` only when empty).
fn chunk_len<T>(items: &[T], est: impl Fn(&T) -> usize, elem_byte_cap: usize) -> usize {
    let mut n = 0usize;
    let mut est_bytes = 0usize;
    for item in items {
        let item_est = est(item);
        if n != 0
            && (n >= MAX_SET_ELEMS_PER_MSG || est_bytes.saturating_add(item_est) > elem_byte_cap)
        {
            break;
        }
        est_bytes = est_bytes.saturating_add(item_est);
        n += 1;
    }
    n
}

/// Shared slice packer: packs `ops`, partitioned into consecutive indivisible units
/// of `unit_lens` ops each (the lengths sum to `ops.len()`), into complete
/// `NFNL_MSG_BATCH_BEGIN..END` batches within `limit` bytes, never splitting a unit.
///
/// Pass 1 sizes each unit straight from its `ops` sub-slice with one warm probe batch
/// and records only per-batch op counts; pass 2 moves the ops, in order, into
/// exactly-sized batches (no per-unit `Vec`, no regrowth of the current batch).
fn pack_groups_raw(
    ops: Vec<NftOp>,
    unit_lens: impl IntoIterator<Item = usize>,
    limit: usize,
) -> Result<Vec<NftTransaction>, NftError> {
    if ops.is_empty() {
        return Ok(Vec::new());
    }
    let mut batch_lens: Vec<usize> = Vec::new();
    let mut cur_count = 0usize;
    // One warm, label-free probe batch (wire buffer only) reused for every unit
    // instead of allocating and growing a fresh `NftBatch` per unit.
    let mut group_probe = NftBatch::unlabelled_probe(Some(0));
    let begin_len = group_probe.byte_len();
    let mut cur_wire_len = begin_len;
    let mut start = 0usize;

    for unit_len in unit_lens {
        let end = start.saturating_add(unit_len);
        let Some(unit) = ops.get(start..end) else {
            break;
        };
        start = end;
        if unit.is_empty() {
            continue;
        }
        group_probe.reset_for_reuse();
        for op in unit {
            encode_op_into_batch(&mut group_probe, op)?;
        }
        let group_bytes = group_probe.byte_len().saturating_sub(begin_len);
        let single_group_wire_len = begin_len
            .saturating_add(group_bytes)
            .saturating_add(NFNL_BATCH_END_LEN);
        if single_group_wire_len > limit {
            return Err(NftError::new(
                NftErrorKind::InvalidInput,
                "pack_groups_raw",
                format!(
                    "indivisible CutoverGroup wire size {single_group_wire_len} exceeds max_datagram_bytes {limit}"
                ),
            ));
        }

        if cur_count != 0
            && cur_wire_len
                .saturating_add(group_bytes)
                .saturating_add(NFNL_BATCH_END_LEN)
                > limit
        {
            batch_lens.push(cur_count);
            cur_count = 0;
            cur_wire_len = begin_len;
        }
        cur_wire_len = cur_wire_len.saturating_add(group_bytes);
        cur_count = cur_count.saturating_add(unit.len());
    }

    if cur_count != 0 {
        batch_lens.push(cur_count);
    }
    let mut rest = ops.into_iter();
    Ok(batch_lens
        .into_iter()
        .map(|len| NftTransaction {
            ops: rest.by_ref().take(len).collect(),
        })
        .collect())
}

/// Splits an [`NftTransaction`] into one or more complete, self-contained
/// `NFNL_MSG_BATCH_BEGIN..END` sub-transactions, each fitting within `max_datagram_bytes`.
pub fn split_transaction_into_batches(
    txn: &NftTransaction,
    max_datagram_bytes: usize,
) -> Result<Vec<NftTransaction>, NftError> {
    if txn.ops.is_empty() {
        return Ok(Vec::new());
    }
    let limit = max_datagram_bytes;
    let elem_byte_cap = limit.saturating_sub(512).clamp(64, MAX_SET_ELEM_LIST_BYTES);

    // Clone each op straight into its normalized chunks instead of deep-cloning the
    // whole op list up front and then re-chunking the clone.
    let mut normalized = Vec::with_capacity(txn.ops.len());
    for op in &txn.ops {
        normalize_op_cloned_into(op, elem_byte_cap, &mut normalized);
    }
    let units = normalized.len();
    pack_groups_raw(normalized, core::iter::repeat_n(1, units), limit)
}

/// Borrowed counterpart of [`normalize_op_into`] with identical chunk boundaries:
/// clones `op` directly into exactly-sized chunks (an empty element list emits nothing).
fn normalize_op_cloned_into(op: &NftOp, elem_byte_cap: usize, out: &mut Vec<NftOp>) {
    match op {
        NftOp::AddSetElems {
            family,
            table,
            set,
            elems,
        } => {
            let mut rest = elems.as_slice();
            while let Some((chunk, tail)) =
                rest.split_at_checked(chunk_len(rest, estimate_set_elem_bytes, elem_byte_cap))
            {
                if chunk.is_empty() {
                    break;
                }
                out.push(NftOp::AddSetElems {
                    family: *family,
                    table: table.clone(),
                    set: set.clone(),
                    elems: chunk.to_vec(),
                });
                rest = tail;
            }
        }
        NftOp::DeleteSetElems {
            family,
            table,
            set,
            keys,
        } => {
            let mut rest = keys.as_slice();
            while let Some((chunk, tail)) =
                rest.split_at_checked(chunk_len(rest, estimate_set_key_bytes, elem_byte_cap))
            {
                if chunk.is_empty() {
                    break;
                }
                out.push(NftOp::DeleteSetElems {
                    family: *family,
                    table: table.clone(),
                    set: set.clone(),
                    keys: chunk.to_vec(),
                });
                rest = tail;
            }
        }
        other => out.push(other.clone()),
    }
}

fn estimate_set_key_bytes(key: &SmallKey) -> usize {
    key.len().saturating_add(32)
}

fn estimate_set_elem_bytes(elem: &SetElem) -> usize {
    let data_len = match &elem.data {
        crate::wire::SetElemData::None => 0,
        crate::wire::SetElemData::Value(v) => v.len().saturating_add(16),
        crate::wire::SetElemData::Verdict { chain, .. } => {
            chain.as_ref().map_or(0, String::len).saturating_add(32)
        }
    };
    elem.key.len().saturating_add(data_len).saturating_add(32)
}

/// Encodes an IPv4 VIP lookup key (`12 B`):
/// `ip daddr` (4B BE) + `meta l4proto` (1B + 3B pad) + `th dport` (2B BE + 2B pad).
#[must_use]
pub fn encode_svc_key_v4(ip: Ipv4Addr, proto: Protocol, port: u16) -> [u8; 12] {
    let [i0, i1, i2, i3] = ip.octets();
    let [p0, p1] = port.to_be_bytes();
    [i0, i1, i2, i3, proto.number(), 0, 0, 0, p0, p1, 0, 0]
}

/// Encodes an IPv6 VIP lookup key (`24 B`):
/// `ip6 daddr` (16B BE) + `meta l4proto` (1B + 3B pad) + `th dport` (2B BE + 2B pad).
#[must_use]
pub fn encode_svc_key_v6(ip: Ipv6Addr, proto: Protocol, port: u16) -> [u8; 24] {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
    ] = ip.octets();
    let [p0, p1] = port.to_be_bytes();
    [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
        proto.number(),
        0,
        0,
        0,
        p0,
        p1,
        0,
        0,
    ]
}

/// Encodes a NodePort lookup key (`8 B`):
/// `meta l4proto` (1B + 3B pad) + `th dport` (2B BE + 2B pad).
#[must_use]
pub fn encode_nodeport_key(proto: Protocol, port: u16) -> [u8; 8] {
    let [p0, p1] = port.to_be_bytes();
    [proto.number(), 0, 0, 0, p0, p1, 0, 0]
}

/// Encodes a [`DispatchKey`] into an inline [`SmallKey`] without heap allocation.
#[must_use]
pub(crate) fn encode_dispatch_small_key(key: DispatchKey) -> SmallKey {
    match key {
        DispatchKey::Vip {
            ip: IpAddr::V4(v4),
            protocol,
            port,
        } => SmallKey::from(encode_svc_key_v4(v4, protocol, port)),
        DispatchKey::Vip {
            ip: IpAddr::V6(v6),
            protocol,
            port,
        } => SmallKey::from(encode_svc_key_v6(v6, protocol, port)),
        DispatchKey::NodePort { protocol, port, .. } => {
            SmallKey::from(encode_nodeport_key(protocol, port))
        }
    }
}

/// Encodes a [`BackendEndpoint`] into an inline [`SmallKey`] without heap allocation.
#[must_use]
pub(crate) fn encode_endpoint_small_key(ep: BackendEndpoint) -> SmallKey {
    match ep.ip {
        IpAddr::V4(v4) => SmallKey::from(encode_endpoint_v4(v4, ep.port)),
        IpAddr::V6(v6) => SmallKey::from(encode_endpoint_v6(v6, ep.port)),
    }
}

/// Encodes a [`DispatchKey`] to its canonical concatenated wire key bytes.
#[must_use]
pub fn encode_dispatch_key(key: DispatchKey) -> Vec<u8> {
    match key {
        DispatchKey::Vip {
            ip: IpAddr::V4(v4),
            protocol,
            port,
        } => encode_svc_key_v4(v4, protocol, port).to_vec(),
        DispatchKey::Vip {
            ip: IpAddr::V6(v6),
            protocol,
            port,
        } => encode_svc_key_v6(v6, protocol, port).to_vec(),
        DispatchKey::NodePort { protocol, port, .. } => {
            encode_nodeport_key(protocol, port).to_vec()
        }
    }
}

/// Encodes an IPv4 DNAT backend endpoint (`8 B`): `ip` (4B BE) + `port` (2B BE + 2B pad).
#[must_use]
pub fn encode_endpoint_v4(ip: Ipv4Addr, port: u16) -> [u8; 8] {
    let [i0, i1, i2, i3] = ip.octets();
    let [p0, p1] = port.to_be_bytes();
    [i0, i1, i2, i3, p0, p1, 0, 0]
}

/// Encodes an IPv6 DNAT backend endpoint (`20 B`): `ip6` (16B BE) + `port` (2B BE + 2B pad).
#[must_use]
pub fn encode_endpoint_v6(ip: Ipv6Addr, port: u16) -> [u8; 20] {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        a8,
        a9,
        a10,
        a11,
        a12,
        a13,
        a14,
        a15,
    ] = ip.octets();
    let [p0, p1] = port.to_be_bytes();
    [
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, p0, p1, 0, 0,
    ]
}

/// Encodes a [`BackendEndpoint`] to its concatenated DNAT value bytes (`8 B` V4 / `20 B` V6).
#[must_use]
pub fn encode_endpoint(ep: BackendEndpoint) -> Vec<u8> {
    match ep.ip {
        IpAddr::V4(v4) => encode_endpoint_v4(v4, ep.port).to_vec(),
        IpAddr::V6(v6) => encode_endpoint_v6(v6, ep.port).to_vec(),
    }
}

/// Encodes an IPv4 hairpin key (`8 B`: `ip . ip`).
#[must_use]
pub fn encode_hairpin_v4(ip: Ipv4Addr) -> [u8; 8] {
    let [b0, b1, b2, b3] = ip.octets();
    [b0, b1, b2, b3, b0, b1, b2, b3]
}

/// Encodes an IPv6 hairpin key (`32 B`: `ip6 . ip6`).
#[must_use]
pub fn encode_hairpin_v6(ip: Ipv6Addr) -> [u8; 32] {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = ip.octets();
    [
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b0, b1, b2, b3, b4,
        b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
    ]
}

/// Returns the default `NFPROTO_INET` family constant.
#[inline]
#[must_use]
pub const fn table_family() -> u8 {
    NFPROTO_INET
}

/// Returns the set-name suffix (`"v4"` or `"v6"`).
#[inline]
#[must_use]
pub const fn family_suffix(family: IpFamily) -> &'static str {
    family.suffix()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;

    use super::{
        NftOp, chunk_len, estimate_set_elem_bytes, normalize_op_cloned_into, normalize_ops_into,
    };
    use crate::wire::{
        MAX_SET_ELEM_LIST_BYTES, MAX_SET_ELEMS_PER_MSG, NFPROTO_INET, SetElem, SetElemData,
        SmallKey,
    };

    /// Verbatim pre-change `normalize_ops` (`src` at 87613e85): the equivalence oracle.
    fn reference_normalize_ops(ops: Vec<NftOp>, elem_byte_cap: usize) -> Vec<NftOp> {
        let mut normalized = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                NftOp::AddSetElems {
                    family,
                    table,
                    set,
                    elems,
                } => {
                    if elems.is_empty() {
                        continue;
                    }
                    let mut chunk = Vec::new();
                    let mut est_bytes = 0usize;
                    for elem in elems {
                        let elem_est = estimate_set_elem_bytes(&elem);
                        if !chunk.is_empty()
                            && (chunk.len() >= MAX_SET_ELEMS_PER_MSG
                                || est_bytes.saturating_add(elem_est) > elem_byte_cap)
                        {
                            normalized.push(NftOp::AddSetElems {
                                family,
                                table: table.clone(),
                                set: set.clone(),
                                elems: core::mem::take(&mut chunk),
                            });
                            est_bytes = 0;
                        }
                        est_bytes = est_bytes.saturating_add(elem_est);
                        chunk.push(elem);
                    }
                    if !chunk.is_empty() {
                        normalized.push(NftOp::AddSetElems {
                            family,
                            table,
                            set,
                            elems: chunk,
                        });
                    }
                }
                NftOp::DeleteSetElems {
                    family,
                    table,
                    set,
                    keys,
                } => {
                    if keys.is_empty() {
                        continue;
                    }
                    let mut chunk = Vec::new();
                    let mut est_bytes = 0usize;
                    for key in keys {
                        let key_est = key.len().saturating_add(32);
                        if !chunk.is_empty()
                            && (chunk.len() >= MAX_SET_ELEMS_PER_MSG
                                || est_bytes.saturating_add(key_est) > elem_byte_cap)
                        {
                            normalized.push(NftOp::DeleteSetElems {
                                family,
                                table: table.clone(),
                                set: set.clone(),
                                keys: core::mem::take(&mut chunk),
                            });
                            est_bytes = 0;
                        }
                        est_bytes = est_bytes.saturating_add(key_est);
                        chunk.push(key);
                    }
                    if !chunk.is_empty() {
                        normalized.push(NftOp::DeleteSetElems {
                            family,
                            table,
                            set,
                            keys: chunk,
                        });
                    }
                }
                other => normalized.push(other),
            }
        }
        normalized
    }

    fn elem(i: usize, key_len: usize, kind: usize) -> SetElem {
        let byte = u8::try_from(i % 251).unwrap_or(0);
        SetElem {
            key: SmallKey::from(vec![byte; key_len]),
            data: match (kind + i) % 3 {
                0 => SetElemData::None,
                1 => SetElemData::Value(vec![byte; key_len % 20 + 1]),
                _ => SetElemData::Verdict {
                    code: 0xffff_fffd,
                    chain: Some(format!("svc_chain_{}", i % 11)),
                },
            },
        }
    }

    fn op_strategy() -> impl Strategy<Value = NftOp> {
        let table: Arc<str> = Arc::from("rustkube_proxy");
        let table2 = Arc::clone(&table);
        let table3 = Arc::clone(&table);
        prop_oneof![
            (0usize..700, 1usize..48, 0usize..3).prop_map(move |(n, key_len, kind)| {
                NftOp::AddSetElems {
                    family: NFPROTO_INET,
                    table: Arc::clone(&table),
                    set: format!("s{n}"),
                    elems: (0..n).map(|i| elem(i, key_len, kind)).collect(),
                }
            }),
            (0usize..700, 1usize..48).prop_map(move |(n, key_len)| NftOp::DeleteSetElems {
                family: NFPROTO_INET,
                table: Arc::clone(&table2),
                set: format!("d{n}"),
                keys: (0..n)
                    .map(|i| SmallKey::from(vec![u8::try_from(i % 251).unwrap_or(0); key_len]))
                    .collect(),
            }),
            Just(NftOp::FlushSet {
                family: NFPROTO_INET,
                table: table3,
                set: "f".to_owned(),
            }),
        ]
    }

    /// `elem_byte_cap` values: the clamp floor, small, 4/16 KiB datagrams, the ceiling.
    const CAPS: [usize; 5] = [64, 500, 3_584, 15_872, MAX_SET_ELEM_LIST_BYTES];

    proptest! {
        #[test]
        fn normalize_matches_pre_change_reference(
            ops in proptest::collection::vec(op_strategy(), 0..6),
            cap_idx in 0usize..5,
        ) {
            let cap = CAPS[cap_idx];
            let expected = reference_normalize_ops(ops.clone(), cap);
            let mut borrowed = Vec::new();
            for op in &ops {
                normalize_op_cloned_into(op, cap, &mut borrowed);
            }
            prop_assert_eq!(&borrowed, &expected);
            let mut owned = Vec::new();
            normalize_ops_into(ops, cap, &mut owned);
            prop_assert_eq!(owned, expected);
        }
    }

    #[test]
    fn chunk_len_takes_at_least_one_item_and_respects_both_caps() {
        assert_eq!(chunk_len::<u8>(&[], |_| 0, 64), 0);
        assert_eq!(chunk_len(&[1u8], |_| usize::MAX, 64), 1);
        assert_eq!(chunk_len(&[0u8; 300], |_| 0, 64), MAX_SET_ELEMS_PER_MSG);
        assert_eq!(chunk_len(&[0u8; 10], |_| 10, 35), 3);
    }
}
