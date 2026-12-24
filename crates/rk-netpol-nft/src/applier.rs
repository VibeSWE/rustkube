//! Generation-swap applier for the `inet rustkube_netpol` table.
//!
//! Every change is applied as a new generation:
//! 1. **prepare**: the new per-pod chains and sets (unreferenced, so they
//!    change no verdict; may span several batches);
//! 2. **cutover**: ONE atomic batch rewrites the forward chain and swaps the
//!    known-IP set and the verdict maps to the new chains;
//! 3. **cleanup**: every per-generation object not in the new generation is
//!    deleted (found by listing the table, so objects left by a crashed
//!    earlier run are reclaimed too).
//!
//! Fail-closed: a failure before or during cutover leaves the previous
//! generation enforcing (the kernel batch is atomic); a failed cleanup only
//! leaks unreferenced objects until the next sync. The cutover is rendered
//! and sized BEFORE any prepare batch (an oversized one programs nothing),
//! and any failure after a prepare batch committed deletes exactly the
//! just-prepared generation (F-228; F-247: even after an ambiguous prepare,
//! as the cutover was never sent; only an ambiguous cutover, which may have
//! made it live, leaves it to the next cleanup), so a retried failure never
//! piles up unreferenced generations in kernel memory. F-247: every reclaim
//! deletes in bounded batches, each within the datagram limit, every chain
//! (whose rules reference the sets) before any set, so a backlog of any size
//! is reclaimable; what a failed reclaim leaves is counted
//! ([`SyncReport::residue`]) and retried at every sync, an unchanged one
//! included. The table is never
//! deleted on shutdown: rules keep enforcing while the agent is down, and the
//! fail-closed gate keeps new pods unreachable until an agent programs them.
//! Only [`NetpolApplier::remove_table`] (`--network-policy=off`) removes it.
//!
//! Scale limit (F-191): the cutover is ONE netlink datagram, capped at the
//! backend's `max_datagram_bytes` (256 KiB by default, less on a small socket
//! buffer). It carries every live pod IP in the cluster (the fail-closed known
//! set, about 20-40 bytes each) plus this node's ingress/egress verdict-map
//! entries, so a cluster of several thousand pods can exceed it. Such a sync
//! fails with [`ERRNO_EMSGSIZE`] ([`is_cutover_too_large`]): not permanent, so
//! the controller keeps the previous generation enforcing and retries (every
//! change re-evaluates the size) while it reports itself degraded. A chunked
//! atomic swap that lifts the limit is planned.

use std::sync::Arc;

use rk_netpol::Ruleset;
use rk_proxy_nft::{
    CommitStats, DEFAULT_MAX_GENID_RETRIES, NftBackend, NftError, NftErrorKind, NftOp,
    NftTransaction, TableOwnerProbe, pack_ops_into_batches,
};

use crate::render::{NETPOL_TABLE, generation_of, render_for, stable_objects_for};

/// Linux `EMSGSIZE` (`90`): the error kind of a cutover larger than one
/// netlink datagram (see the module docs). Retryable, unlike `InvalidInput`.
pub const ERRNO_EMSGSIZE: i32 = 90;

/// `e` is a cutover that did not fit one netlink datagram (F-191).
#[must_use]
pub fn is_cutover_too_large(e: &NftError) -> bool {
    matches!(e.kind(), NftErrorKind::Kernel { errno } if errno == ERRNO_EMSGSIZE)
}

/// Any generation id: every batch is sent pinned ([`NftBackend::apply_transaction_at_genid`]),
/// carrying a fixed-size `NFNL_BATCH_GENID` attribute, so sizing with any
/// value gives the exact wire length (F-246).
const SIZE_PROBE_GENID: u32 = 1;

/// The wire length of `txn` as it is sent: pinned to a generation.
fn pinned_len(txn: &NftTransaction) -> Result<usize, NftError> {
    Ok(txn.encode(Some(SIZE_PROBE_GENID))?.wire.len())
}

/// Prefix of this table's `NFTA_TABLE_USERDATA` owner marker.
pub const NETPOL_OWNER_PREFIX: &str = "rustkube-netpol/owner/v1/";

/// What one [`NetpolApplier::sync`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Generation now enforcing.
    pub generation: u64,
    /// Batches committed (prepare + cutover + cleanup).
    pub batches: usize,
    /// True when the ruleset was unchanged and nothing was sent.
    pub unchanged: bool,
    /// Per-generation objects cleanup failed to delete (retried next sync).
    pub cleanup_failed: bool,
    /// Per-generation chains and sets of no live generation still in the
    /// table after this sync (F-247): retried at every sync, an unchanged
    /// one included, until `0`.
    pub residue: usize,
}

/// Where a sync failed: what a failed generation may be (F-247).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailedPhase {
    /// A prepare batch: the cutover was never sent, so the generation is
    /// unreferenced, even after an ambiguous prepare commit.
    Prepare,
    /// The cutover: after an ambiguous commit the generation may be live.
    Cutover,
}

/// Programs [`Ruleset`]s into `inet rustkube_netpol`.
pub struct NetpolApplier<B: NftBackend> {
    backend: B,
    marker: Vec<u8>,
    generation: u64,
    applied: Option<Ruleset>,
    /// Objects of no live generation known left in the table (F-247).
    residue: usize,
}

#[cold]
#[inline(never)]
fn err(kind: NftErrorKind, ctx: &str, detail: String) -> NftError {
    NftError::new(kind, ctx, detail)
}

/// The fail-closed refusal of a table another owner left (kept: it may be a
/// live agent's), with whose it is and how to clear it safely when stale
/// (F-274: a node re-created under a new name on the same host found the
/// table its previous agent left).
#[cold]
#[inline(never)]
fn err_foreign_table(family_name: &str, ours: &[u8], userdata: Option<&[u8]>) -> NftError {
    let prefix = NETPOL_OWNER_PREFIX.as_bytes();
    let node = |m: &[u8]| String::from_utf8_lossy(m.strip_prefix(prefix).unwrap_or(m)).into_owned();
    let delete = format!("`nft delete table {family_name} {NETPOL_TABLE}`");
    let detail = match userdata {
        Some(u) if u.starts_with(prefix) => {
            let old = node(u);
            format!(
                "{family_name} {NETPOL_TABLE} exists with owner marker {:?}: the RustKube node agent of node \
                 {old:?} created it, not this one (node {:?}); refusing to program it. If no \
                 RustKube agent for node {old:?} runs on this host any more (the node was renamed \
                 or re-created, or its cluster torn down while it was stopped), the table is \
                 stale: delete it with {delete} and restart. While that agent still runs, \
                 deleting it stops that agent's NetworkPolicy enforcement",
                String::from_utf8_lossy(u),
                node(ours),
            )
        }
        Some(u) => format!(
            "{family_name} {NETPOL_TABLE} exists with owner marker {:?}, not a RustKube node agent's; \
             refusing to program it. Delete it with {delete} only once whatever created it is \
             gone",
            String::from_utf8_lossy(u)
        ),
        None => format!(
            "{family_name} {NETPOL_TABLE} exists with no owner marker, so RustKube did not create it; \
             refusing to program it. Delete it with {delete} only once whatever created it is \
             gone"
        ),
    };
    err(NftErrorKind::ForeignTable, "probe netpol table", detail)
}

impl<B: NftBackend> NetpolApplier<B> {
    /// `marker` must start with [`NETPOL_OWNER_PREFIX`] and should be persisted
    /// by the caller, so a restarted agent re-adopts the table it created.
    ///
    /// # Errors
    /// [`NftErrorKind::InvalidInput`] for a marker without the prefix.
    pub fn new(backend: B, marker: Vec<u8>) -> Result<Self, NftError> {
        if !marker.starts_with(NETPOL_OWNER_PREFIX.as_bytes()) || marker.len() > 128 {
            return Err(err(
                NftErrorKind::InvalidInput,
                "netpol owner marker",
                "marker must start with NETPOL_OWNER_PREFIX and fit NFT_USERDATA_MAXLEN".into(),
            ));
        }
        Ok(Self {
            backend,
            marker,
            generation: 0,
            applied: None,
            residue: 0,
        })
    }

    /// The backend (tests inspect the fake ruleset through it).
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The last ruleset whose cutover is CONFIRMED to enforce: `None` after
    /// a sync whose outcome is unknown ([`NftErrorKind::AmbiguousCommit`],
    /// F-243), until a later sync's cutover is acknowledged.
    pub fn applied(&self) -> Option<&Ruleset> {
        self.applied.as_ref()
    }

    fn probe(&self) -> Result<bool, NftError> {
        match self.backend.probe_table_owner(NETPOL_TABLE)? {
            TableOwnerProbe::Absent => Ok(false),
            TableOwnerProbe::Present { userdata } if userdata.as_deref() == Some(&self.marker) => {
                Ok(true)
            }
            TableOwnerProbe::Present { userdata } => Err(err_foreign_table(
                self.backend.capabilities().table_family_name(),
                &self.marker,
                userdata.as_deref(),
            )),
        }
    }

    /// Commits `txn` into our existing table: generation read first, owner
    /// probed, batch pinned to that generation, retried on conflict.
    fn commit_owned(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
        let mut conflicts = 0usize;
        loop {
            let genid = self.backend.get_genid()?;
            if !self.probe()? {
                return Err(NftError::kernel(
                    rk_proxy_nft::ERRNO_ENOENT,
                    "netpol batch",
                    format!(
                        "{} {NETPOL_TABLE} vanished",
                        self.backend.capabilities().table_family_name()
                    ),
                ));
            }
            match self.backend.apply_transaction_at_genid(txn, genid) {
                Err(e) if e.is_genid_conflict() && conflicts < DEFAULT_MAX_GENID_RETRIES => {
                    conflicts += 1;
                }
                other => return other.map_err(|e| self.oversized_as_retryable(txn, e)),
            }
        }
    }

    /// F-246: a batch the backend refused as larger than its datagram limit
    /// (`InvalidInput`, permanent at the backend) is a retryable
    /// [`ERRNO_EMSGSIZE`] here, like an oversized cutover found by sizing:
    /// the limit can shrink after sizing (a reopened socket re-derives it),
    /// and a later, smaller desired policy must still be programmed instead
    /// of the controller exiting.
    fn oversized_as_retryable(&self, txn: &NftTransaction, e: NftError) -> NftError {
        if !matches!(e.kind(), NftErrorKind::InvalidInput) {
            return e;
        }
        let max = self.backend.max_datagram_bytes();
        match pinned_len(txn) {
            Ok(bytes) if bytes > max => err(
                NftErrorKind::Kernel {
                    errno: ERRNO_EMSGSIZE,
                },
                e.context(),
                format!(
                    "{}: the {bytes}-byte batch is over the {max}-byte netlink datagram limit; \
                     retried",
                    e.detail()
                ),
            ),
            _ => e,
        }
    }

    /// Programs `rs`. On a definite error the previous generation keeps
    /// enforcing.
    ///
    /// "Unchanged" is only ever reported against a CONFIRMED cutover
    /// (F-243): a sync failing with [`NftErrorKind::AmbiguousCommit`] (a
    /// lost acknowledgement; its cutover may have committed) drops the
    /// applied snapshot, so the next sync reprograms whatever is desired,
    /// even the previous ruleset, instead of reporting a stale "unchanged"
    /// while the kernel may enforce the intervening, possibly more
    /// permissive, policy. A definite failure keeps the snapshot: the kernel
    /// batch is atomic, so the previous generation provably still enforces.
    ///
    /// # Errors
    /// Backend, ownership ([`NftErrorKind::ForeignTable`]) or oversized
    /// cutover ([`ERRNO_EMSGSIZE`], retryable) errors. Nothing of the failed
    /// generation is left in the table (F-228), unless deleting it failed
    /// too (said in the error; reclaimed by the next successful sync).
    pub fn sync(&mut self, rs: &Ruleset) -> Result<SyncReport, NftError> {
        let ipv6 = self.backend.capabilities().supports_ipv6();
        if self
            .applied
            .as_ref()
            .is_some_and(|prev| rulesets_equivalent(prev, rs, ipv6))
        {
            // F-247: residue is retried even while nothing changes; the
            // confirmed `self.generation` is the one enforcing.
            let mut batches = 0usize;
            let cleanup_failed =
                self.residue > 0 && self.cleanup(self.generation, &mut batches).is_err();
            return Ok(SyncReport {
                generation: self.generation,
                batches,
                unchanged: true,
                cleanup_failed,
                residue: self.residue,
            });
        }
        let confirmed = self.applied.take();
        match self.program(rs) {
            Ok(report) => {
                self.applied = Some(rs.clone());
                Ok(report)
            }
            Err(e) => {
                if !e.is_ambiguous_commit() {
                    self.applied = confirmed;
                }
                Err(e)
            }
        }
    }

    /// [`Self::sync`] past the "unchanged" shortcut; leaves `applied` to it.
    fn program(&mut self, rs: &Ruleset) -> Result<SyncReport, NftError> {
        let max = self.backend.max_datagram_bytes();
        let mut batches = 0usize;
        let exists = self.probe()?;
        let inv = if exists {
            self.backend.list_table_objects(NETPOL_TABLE)?
        } else {
            rk_proxy_nft::TableInventory::default()
        };
        let family = self.backend.capabilities().table_family;
        let present =
            |n: &str| inv.base_chains.iter().any(|c| c == n) || inv.sets.iter().any(|s| s == n);
        let mut stable: Vec<NftOp> = stable_objects_for(family)
            .into_iter()
            .filter(|op| match op {
                NftOp::AddBaseChain { name, .. } => !present(name),
                NftOp::AddSet { spec, .. } => !present(&spec.name),
                _ => true,
            })
            .collect();
        if !exists {
            let mut first = NftTransaction::new();
            first.push(NftOp::CreateTableExclusive {
                family,
                name: NETPOL_TABLE.to_owned(),
                owner: self.marker.clone(),
            });
            for op in stable.drain(..) {
                first.push(op);
            }
            self.backend.apply_transaction(&first)?;
            batches += 1;
        }
        let old_max = inv
            .regular_chains
            .iter()
            .chain(&inv.sets)
            .filter_map(|n| generation_of(n))
            .max()
            .unwrap_or(0);
        let generation = self.generation.max(old_max).saturating_add(1);
        let rendered = render_for(rs, generation, family);
        // F-228: render and size the cutover (pure) BEFORE anything of the
        // new generation reaches the kernel, so an oversized one creates
        // nothing for its retries to leak. F-246: sized exactly as sent,
        // pinned to a generation.
        let mut cut = NftTransaction::new();
        for op in rendered.cutover {
            cut.push(op);
        }
        let bytes = pinned_len(&cut)?;
        if bytes > max {
            let local = rs
                .pods
                .iter()
                .filter(|p| p.ingress.is_some() || p.egress.is_some())
                .count();
            return Err(err(
                NftErrorKind::Kernel {
                    errno: ERRNO_EMSGSIZE,
                },
                "netpol cutover",
                format!(
                    "the atomic cutover is {bytes} bytes, over the {max}-byte netlink datagram \
                     limit (cluster pod IPs in the fail-closed set: {}, isolated local pods: \
                     {local}); the previous generation stays enforced",
                    rs.known_ips.len()
                ),
            ));
        }
        let mut prepare = stable;
        prepare.extend(rendered.prepare);
        let packed = pack_ops_into_batches(prepare, max)?;
        if let Err((phase, e)) = self.prepare_and_cut(&packed, &cut, &mut batches) {
            return Err(self.discard_failed_generation(generation, phase, e));
        }
        self.generation = generation;
        let cleanup_failed = self.cleanup(generation, &mut batches).is_err();
        Ok(SyncReport {
            generation,
            batches,
            unchanged: false,
            cleanup_failed,
            residue: self.residue,
        })
    }

    /// Reprograms `rs` as a new generation even when it equals the applied
    /// ruleset, repairing drift the kernel picked up behind our back (a
    /// flushed known set or verdict map, an edited or deleted chain, a
    /// dropped table): the in-memory "unchanged" shortcut of [`Self::sync`]
    /// cannot see it. The swap is the usual atomic cutover, so traffic never
    /// sees a half-repaired table.
    ///
    /// # Errors
    /// As [`Self::sync`].
    pub fn resync(&mut self, rs: &Ruleset) -> Result<SyncReport, NftError> {
        self.applied = None;
        self.sync(rs)
    }

    /// Commits the prepare batches, then the atomic cutover; an error says
    /// which phase failed.
    fn prepare_and_cut(
        &self,
        prepare: &[NftTransaction],
        cut: &NftTransaction,
        batches: &mut usize,
    ) -> Result<(), (FailedPhase, NftError)> {
        for txn in prepare {
            self.commit_owned(txn)
                .map_err(|e| (FailedPhase::Prepare, e))?;
            *batches += 1;
        }
        self.commit_owned(cut)
            .map_err(|e| (FailedPhase::Cutover, e))?;
        *batches += 1;
        Ok(())
    }

    /// F-228: after `cause` failed the prepare or cutover of `generation`,
    /// deletes exactly that generation's chains and sets (best effort: a
    /// failure is appended to `cause` and counted as residue, reclaimed by
    /// the next sync). The live generation is never touched: `generation` is
    /// newer than every generation in the table. F-247: only an ambiguous
    /// CUTOVER skips the delete (it may have made `generation` the live
    /// one); after a failed prepare, ambiguous or not, the cutover was never
    /// sent and the generation is unreferenced. Returns `cause`, keeping its
    /// kind.
    fn discard_failed_generation(
        &mut self,
        generation: u64,
        phase: FailedPhase,
        cause: NftError,
    ) -> NftError {
        if phase == FailedPhase::Cutover && cause.is_ambiguous_commit() {
            return cause;
        }
        let mut batches = 0usize;
        let mut remaining = 0usize;
        let res = self.delete_generations(|g| g == generation, &mut batches, &mut remaining);
        self.residue = self.residue.saturating_add(remaining);
        match res {
            Ok(()) => cause,
            Err(e) => err(
                cause.kind(),
                cause.context(),
                format!(
                    "{}; deleting the unused generation {generation} also failed (retried at \
                     the next sync): {e}",
                    cause.detail()
                ),
            ),
        }
    }

    /// Deletes every per-generation chain and set whose generation matches
    /// `doomed` in bounded batches (each within the datagram limit), every
    /// chain (whose rules reference the sets) before any set; `batches`
    /// counts the committed ones and `remaining` is what is left matching
    /// (`1` at least when the table could not even be listed).
    fn delete_generations(
        &self,
        doomed: impl Fn(u64) -> bool,
        batches: &mut usize,
        remaining: &mut usize,
    ) -> Result<(), NftError> {
        *remaining = (*remaining).max(1);
        let family = self.backend.capabilities().table_family;
        let inv = self.backend.list_table_objects(NETPOL_TABLE)?;
        let hit = |n: &&String| generation_of(n).is_some_and(&doomed);
        let table_arc: Arc<str> = Arc::from(NETPOL_TABLE);
        let chains: Vec<NftOp> = inv
            .regular_chains
            .iter()
            .filter(hit)
            .map(|c| NftOp::DeleteChain {
                family,
                table: Arc::clone(&table_arc),
                name: c.clone(),
            })
            .collect();
        let sets: Vec<NftOp> = inv
            .sets
            .iter()
            .filter(hit)
            .map(|s| NftOp::DeleteSet {
                family,
                table: Arc::clone(&table_arc),
                name: s.clone(),
            })
            .collect();
        *remaining = chains.len() + sets.len();
        let max = self.backend.max_datagram_bytes();
        for ops in [chains, sets] {
            for txn in pack_ops_into_batches(ops, max)? {
                self.commit_owned(&txn)?;
                *batches += 1;
                *remaining = remaining.saturating_sub(txn.len());
            }
        }
        Ok(())
    }

    /// Reclaims every generation but `keep`; [`Self::residue`] is what is
    /// left.
    fn cleanup(&mut self, keep: u64, batches: &mut usize) -> Result<(), NftError> {
        let mut remaining = self.residue;
        let res = self.delete_generations(|g| g != keep, batches, &mut remaining);
        self.residue = remaining;
        res
    }

    /// Per-generation objects of no live generation known left in the table
    /// (F-247).
    #[must_use]
    pub fn residue(&self) -> usize {
        self.residue
    }

    /// `--network-policy=off`: deletes a table left by an earlier native run
    /// (any marker with [`NETPOL_OWNER_PREFIX`]), so its fail-closed gate stops
    /// dropping new pods. A table with a foreign marker is left alone.
    ///
    /// # Errors
    /// Backend errors and [`NftErrorKind::ForeignTable`].
    pub fn remove_table(backend: &B) -> Result<bool, NftError> {
        let caps = backend.capabilities();
        let genid = backend.get_genid()?;
        match backend.probe_table_owner(NETPOL_TABLE)? {
            TableOwnerProbe::Absent => Ok(false),
            TableOwnerProbe::Present { userdata }
                if userdata
                    .as_deref()
                    .is_some_and(|u| u.starts_with(NETPOL_OWNER_PREFIX.as_bytes())) =>
            {
                let mut txn = NftTransaction::new();
                txn.push(NftOp::DeleteTable {
                    family: caps.table_family,
                    name: NETPOL_TABLE.to_owned(),
                });
                backend.apply_transaction_at_genid(&txn, genid)?;
                Ok(true)
            }
            TableOwnerProbe::Present { .. } => Err(err(
                NftErrorKind::ForeignTable,
                "remove netpol table",
                format!("{} {NETPOL_TABLE} is not ours", caps.table_family_name()),
            )),
        }
    }
}

/// Returns `true` when `a` and `b` render identical rulesets for the active
/// table family (`inet` compares full `Ruleset`; IPv4-only ignores IPv6-only
/// pods, IPs, CIDRs, and peer rules so IPv6-only churn hits the unchanged fast path).
fn rulesets_equivalent(a: &Ruleset, b: &Ruleset, ipv6: bool) -> bool {
    if ipv6 {
        return a == b;
    }
    let eq_iter = |x: &[std::net::IpAddr], y: &[std::net::IpAddr]| {
        x.iter()
            .filter(|ip| ip.is_ipv4())
            .eq(y.iter().filter(|ip| ip.is_ipv4()))
    };
    if !eq_iter(&a.known_ips, &b.known_ips) {
        return false;
    }
    if !a
        .gate_cidrs
        .iter()
        .filter(|c| c.addr().is_ipv4())
        .eq(b.gate_cidrs.iter().filter(|c| c.addr().is_ipv4()))
    {
        return false;
    }
    let v4_chain_eq =
        |x: Option<&rk_netpol::ChainPlan>, y: Option<&rk_netpol::ChainPlan>| match (x, y) {
            (None, None) => true,
            (Some(cx), Some(cy)) => cx
                .rules
                .iter()
                .filter(|r| !matches!(r.addr, rk_netpol::AddrMatch::Prefixes { v6: true, .. }))
                .eq(cy.rules.iter().filter(|r| {
                    !matches!(r.addr, rk_netpol::AddrMatch::Prefixes { v6: true, .. })
                })),
            _ => false,
        };
    let mut pa = a
        .pods
        .iter()
        .filter(|p| p.ips.iter().any(std::net::IpAddr::is_ipv4));
    let mut pb = b
        .pods
        .iter()
        .filter(|p| p.ips.iter().any(std::net::IpAddr::is_ipv4));
    loop {
        match (pa.next(), pb.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if !eq_iter(&x.ips, &y.ips)
                    || !v4_chain_eq(x.ingress.as_ref(), y.ingress.as_ref())
                    || !v4_chain_eq(x.egress.as_ref(), y.egress.as_ref())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
}
