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
//! leaks unreferenced objects until the next sync. The table is never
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

use rk_netpol::Ruleset;
use rk_proxy_nft::{
    CommitStats, DEFAULT_MAX_GENID_RETRIES, NFPROTO_INET, NftBackend, NftError, NftErrorKind,
    NftOp, NftTransaction, TableOwnerProbe, pack_ops_into_batches,
};

use crate::render::{NETPOL_TABLE, generation_of, render, stable_objects};

/// Linux `EMSGSIZE` (`90`): the error kind of a cutover larger than one
/// netlink datagram (see the module docs). Retryable, unlike `InvalidInput`.
pub const ERRNO_EMSGSIZE: i32 = 90;

/// `e` is a cutover that did not fit one netlink datagram (F-191).
#[must_use]
pub fn is_cutover_too_large(e: &NftError) -> bool {
    matches!(e.kind(), NftErrorKind::Kernel { errno } if errno == ERRNO_EMSGSIZE)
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
}

/// Programs [`Ruleset`]s into `inet rustkube_netpol`.
pub struct NetpolApplier<B: NftBackend> {
    backend: B,
    marker: Vec<u8>,
    generation: u64,
    applied: Option<Ruleset>,
}

#[cold]
#[inline(never)]
fn err(kind: NftErrorKind, ctx: &str, detail: String) -> NftError {
    NftError::new(kind, ctx, detail)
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
        })
    }

    /// The backend (tests inspect the fake ruleset through it).
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The last successfully cut-over ruleset.
    pub fn applied(&self) -> Option<&Ruleset> {
        self.applied.as_ref()
    }

    fn probe(&self) -> Result<bool, NftError> {
        match self.backend.probe_table_owner(NETPOL_TABLE)? {
            TableOwnerProbe::Absent => Ok(false),
            TableOwnerProbe::Present { userdata } if userdata.as_deref() == Some(&self.marker) => {
                Ok(true)
            }
            TableOwnerProbe::Present { userdata } => Err(err(
                NftErrorKind::ForeignTable,
                "probe netpol table",
                format!(
                    "inet {NETPOL_TABLE} exists with owner {:?}; refusing to program it",
                    userdata.map(|u| String::from_utf8_lossy(&u).into_owned())
                ),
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
                    format!("inet {NETPOL_TABLE} vanished"),
                ));
            }
            match self.backend.apply_transaction_at_genid(txn, genid) {
                Err(e) if e.is_genid_conflict() && conflicts < DEFAULT_MAX_GENID_RETRIES => {
                    conflicts += 1;
                }
                other => return other,
            }
        }
    }

    /// Programs `rs`. On error the previous generation keeps enforcing.
    ///
    /// # Errors
    /// Backend, ownership ([`NftErrorKind::ForeignTable`]) or oversized
    /// cutover ([`NftErrorKind::InvalidInput`]) errors.
    pub fn sync(&mut self, rs: &Ruleset) -> Result<SyncReport, NftError> {
        if self.applied.as_ref() == Some(rs) {
            return Ok(SyncReport {
                generation: self.generation,
                unchanged: true,
                ..SyncReport::default()
            });
        }
        let max = self.backend.max_datagram_bytes();
        let mut batches = 0usize;
        let exists = self.probe()?;
        let inv = if exists {
            self.backend.list_table_objects(NETPOL_TABLE)?
        } else {
            rk_proxy_nft::TableInventory::default()
        };
        let present =
            |n: &str| inv.base_chains.iter().any(|c| c == n) || inv.sets.iter().any(|s| s == n);
        let mut stable: Vec<NftOp> = stable_objects()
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
                family: NFPROTO_INET,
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
        let rendered = render(rs, generation);
        let mut prepare = stable;
        prepare.extend(rendered.prepare);
        for txn in pack_ops_into_batches(prepare, max)? {
            self.commit_owned(&txn)?;
            batches += 1;
        }
        let mut cut = NftTransaction::new();
        for op in rendered.cutover {
            cut.push(op);
        }
        let bytes = cut.encode(None)?.wire.len();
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
        self.commit_owned(&cut)?;
        batches += 1;
        self.generation = generation;
        self.applied = Some(rs.clone());
        let cleanup_failed = self.cleanup(generation, &mut batches).is_err();
        Ok(SyncReport {
            generation,
            batches,
            unchanged: false,
            cleanup_failed,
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

    fn cleanup(&self, keep: u64, batches: &mut usize) -> Result<(), NftError> {
        let inv = self.backend.list_table_objects(NETPOL_TABLE)?;
        let stale = |n: &&String| generation_of(n).is_some_and(|g| g != keep);
        // Chains first (their rules reference the sets), then sets.
        let mut ops: Vec<NftOp> = inv
            .regular_chains
            .iter()
            .filter(stale)
            .map(|c| NftOp::DeleteChain {
                family: NFPROTO_INET,
                table: NETPOL_TABLE.to_owned(),
                name: c.clone(),
            })
            .collect();
        ops.extend(inv.sets.iter().filter(stale).map(|s| NftOp::DeleteSet {
            family: NFPROTO_INET,
            table: NETPOL_TABLE.to_owned(),
            name: s.clone(),
        }));
        if ops.is_empty() {
            return Ok(());
        }
        let mut txn = NftTransaction::new();
        for op in ops {
            txn.push(op);
        }
        self.commit_owned(&txn)?;
        *batches += 1;
        Ok(())
    }

    /// `--network-policy=off`: deletes a table left by an earlier native run
    /// (any marker with [`NETPOL_OWNER_PREFIX`]), so its fail-closed gate stops
    /// dropping new pods. A table with a foreign marker is left alone.
    ///
    /// # Errors
    /// Backend errors and [`NftErrorKind::ForeignTable`].
    pub fn remove_table(backend: &B) -> Result<bool, NftError> {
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
                    family: NFPROTO_INET,
                    name: NETPOL_TABLE.to_owned(),
                });
                backend.apply_transaction_at_genid(&txn, genid)?;
                Ok(true)
            }
            TableOwnerProbe::Present { .. } => Err(err(
                NftErrorKind::ForeignTable,
                "remove netpol table",
                format!("inet {NETPOL_TABLE} is not ours"),
            )),
        }
    }
}
