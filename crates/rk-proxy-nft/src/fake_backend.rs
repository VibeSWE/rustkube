//! Deterministic in-memory transactional `nf_tables` backend for testing.

use super::*;

/// Snapshot of one chain inside [`FakeNftState`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FakeChainState {
    /// Base-chain hook (if hooked) or `None` for regular jump/goto chains.
    pub hook: Option<BaseChainHook>,
    /// Ordered rules installed in this chain.
    pub rules: Vec<Vec<NftExpr>>,
}

/// Snapshot of one set/map inside [`FakeNftState`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FakeSetState {
    /// Set/map specification.
    pub spec: SetSpec,
    /// Active elements keyed by raw wire key bytes.
    pub elements: BTreeMap<Vec<u8>, SetElemData>,
}

/// Snapshot of one `nf_tables` table inside [`FakeNftState`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FakeTableState {
    /// Netfilter family (`NFPROTO_INET`).
    pub family: u8,
    /// Chains indexed by name.
    pub chains: BTreeMap<String, FakeChainState>,
    /// Sets/maps indexed by name.
    pub sets: BTreeMap<String, FakeSetState>,
    /// `NFTA_TABLE_USERDATA` set at creation (R4 P1-3 owner marker).
    pub userdata: Option<Vec<u8>>,
}

/// Record of one committed transaction in [`FakeNftBackend`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FakeBatchRecord {
    /// Generation ID after committing this batch.
    pub genid: u32,
    /// Number of operations in the batch.
    pub ops: usize,
    /// Number of set elements added.
    pub elements_added: usize,
    /// Number of set elements removed.
    pub elements_removed: usize,
    /// Wire length of the encoded netlink batch.
    pub wire_bytes: usize,
    /// Complete wire bytes (`NFNL_MSG_BATCH_BEGIN..END`) transmitted in this datagram.
    pub wire: Vec<u8>,
    /// Copy of the transaction ops for assertions.
    pub transaction: NftTransaction,
}

/// Complete in-memory state tracked by [`FakeNftBackend`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FakeNftState {
    /// Current generation ID (incremented on every committed transaction).
    pub genid: u32,
    /// Tables indexed by `(family, table_name)`.
    pub tables: BTreeMap<(u8, String), FakeTableState>,
}

struct FakeNftInner {
    state: FakeNftState,
    history: Vec<FakeBatchRecord>,
    injected_errors: VecDeque<Option<NftError>>,
    /// Upcoming commits that apply, then report `AmbiguousCommit`.
    ambiguous_after_commit: usize,
    max_genid_retries: usize,
    max_datagram_bytes: usize,
    /// R5: per upcoming [`NftBackend::probe_table_owner`] call (in order):
    /// `Some(err)` fails it instead of probing, `None` probes normally.
    probe_errors: VecDeque<Option<NftError>>,
    /// R5: re-seeded `(name, userdata)` tables, one per subsequent
    /// successful probe, applied right AFTER that probe read the state (a
    /// concurrent out-of-band replacement between probe and commit).
    /// R6: `None` entries are probes that pass without a re-seed.
    after_probe_reseed: VecDeque<Option<(String, Option<Vec<u8>>)>>,
    /// R5: number of [`NftBackend::apply_transaction_at_genid`] calls the
    /// fake rejected with `ERESTART` (generation moved on).
    pinned_conflicts: usize,
    /// Simulated kernel `nf_tables` capabilities (defaults to [`NftCapabilities::full`]).
    caps: NftCapabilities,
    /// Simulated node-local IPv4 addresses returned when `!caps.fib`.
    local_ipv4_addrs: Vec<Ipv4Addr>,
}

/// Source of [`FakeNftBackend`] ownership scopes.
static FAKE_OWNERSHIP_SCOPES: AtomicU64 = AtomicU64::new(0);

/// Deterministic in-memory transactional `nf_tables` verifier for testing.
///
/// * Wire-encodes EVERY transaction through [`NftTransaction::encode`] so wire
///   serialization is continuously tested.
/// * Applies operations atomically on a cloned state snapshot (rolling back on
///   any error, matching kernel batch atomicity!).
/// * Enforces kernel `ENOENT` / `EEXIST` invariants and supports deterministic
///   fault injection (`inject_error`) for testing desync recovery & genid retries.
pub struct FakeNftBackend {
    inner: Mutex<FakeNftInner>,
    /// Process-unique id of this in-memory ruleset: scopes its
    /// [`Self::acquire_table_ownership`] locks.
    ownership_scope: u64,
}

impl Default for FakeNftBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeNftBackend {
    /// Creates an empty [`FakeNftBackend`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(FakeNftInner {
                state: FakeNftState::default(),
                history: Vec::new(),
                injected_errors: VecDeque::new(),
                ambiguous_after_commit: 0,
                max_genid_retries: DEFAULT_MAX_GENID_RETRIES,
                max_datagram_bytes: DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
                probe_errors: VecDeque::new(),
                after_probe_reseed: VecDeque::new(),
                pinned_conflicts: 0,
                caps: NftCapabilities::full(),
                local_ipv4_addrs: Vec::new(),
            }),
            ownership_scope: FAKE_OWNERSHIP_SCOPES.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Exclusive ownership of `inet <table>` in **this** in-memory ruleset
    /// (the fake's counterpart of the kernel's per-netns
    /// [`crate::TableOwnership::acquire`]): an abstract `AF_UNIX` lock named
    /// after this process and backend instance, so independent fakes —
    /// in one process or in concurrent test processes sharing a network
    /// namespace — never contend, while two proxies on the SAME fake (or a
    /// restart racing a still-live predecessor) are refused exactly like
    /// two live instances in one netns. Released on drop, like the real
    /// lock.
    ///
    /// # Errors
    /// As [`crate::TableOwnership::acquire`].
    pub fn acquire_table_ownership(&self, table: &str) -> Result<crate::TableOwnership, NftError> {
        let lock_name = format!(
            "rk-nft-fake/{:x}/{:x}/{table}",
            std::process::id(),
            self.ownership_scope
        );
        crate::TableOwnership::acquire_named(&lock_name, table)
    }

    /// Overrides the maximum single-datagram wire size enforced by this verifier
    /// (for testing staged multi-batch `NFNL_MSG_BATCH_BEGIN..END` cutover).
    #[must_use]
    pub fn with_max_datagram_bytes(self, limit: usize) -> Self {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_datagram_bytes = limit;
        self
    }

    /// Configures simulated kernel `nf_tables` capabilities (e.g.
    /// [`NftCapabilities::ipv4_only`] to simulate stock `pithings/unkernel`).
    ///
    /// Transactions violating `caps` (such as `NFPROTO_INET` on an IPv4-only
    /// backend, or `Numgen`/`Fib`/`Reject` expressions when disabled) are
    /// rejected with matching Linux errnos (`EOPNOTSUPP` / `ENOENT`).
    #[must_use]
    pub fn with_capabilities(self, caps: NftCapabilities) -> Self {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .caps = caps;
        self
    }

    /// Configures node-local IPv4 addresses returned by
    /// [`NftBackend::fallback_local_ipv4_addrs`] when `!caps.fib`.
    #[must_use]
    pub fn with_local_ipv4_addrs(self, addrs: Vec<Ipv4Addr>) -> Self {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .local_ipv4_addrs = addrs;
        self
    }

    /// Seeds a synthetic element into an existing set/map (e.g. simulating a dynamic
    /// packet-path `dynset` ClientIP affinity entry in tests).
    pub fn seed_set_elem(
        &self,
        family: u8,
        table: &str,
        set: &str,
        key: Vec<u8>,
        data: SetElemData,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = guard
            .state
            .tables
            .get_mut(&(family, table.to_owned()))
            .and_then(|t| t.sets.get_mut(set))
        {
            s.elements.insert(key, data);
        }
    }

    /// Queues an error to be returned by the next [`Self::apply_transaction`] attempt
    /// (for testing `ENOENT`/`EEXIST` full-resync recovery or genid conflict retry).
    pub fn inject_error(&self, err: NftError) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.injected_errors.push_back(Some(err));
    }

    /// Queues an error to be returned after `skip_calls` successful
    /// [`Self::apply_transaction`] calls (for testing mid-`prepare` staged failures).
    pub fn inject_error_after(&self, skip_calls: usize, err: NftError) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in 0..skip_calls {
            guard.injected_errors.push_back(None);
        }
        guard.injected_errors.push_back(Some(err));
    }

    /// R4 P1-3: the next `n` successful [`Self::apply_transaction`] commits
    /// are applied to the state and THEN reported as
    /// [`NftErrorKind::AmbiguousCommit`] (a lost ACK after the kernel
    /// committed).
    pub fn ambiguous_after_next_commits(&self, n: usize) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ambiguous_after_commit = n;
    }

    /// R4 P1-3: creates an empty `(family, name)` table out of band (as a
    /// foreign tool would), carrying `userdata` as its
    /// `NFTA_TABLE_USERDATA` (`None`: no marker).
    pub fn seed_foreign_table(&self, family: u8, name: &str, userdata: Option<Vec<u8>>) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.state.tables.insert(
            (family, name.to_owned()),
            FakeTableState {
                family,
                userdata,
                ..FakeTableState::default()
            },
        );
        guard.state.genid = guard.state.genid.wrapping_add(1);
    }

    /// R5: the next [`NftBackend::probe_table_owner`] call fails with
    /// `err` (queued in order; the state is not read).
    pub fn inject_probe_error(&self, err: NftError) {
        self.inject_probe_error_after(0, err);
    }

    /// R5: after `skip_calls` normal [`NftBackend::probe_table_owner`]
    /// calls, the next one fails with `err`.
    pub fn inject_probe_error_after(&self, skip_calls: usize, err: NftError) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in 0..skip_calls {
            guard.probe_errors.push_back(None);
        }
        guard.probe_errors.push_back(Some(err));
    }

    /// R5: right AFTER the next successful [`NftBackend::probe_table_owner`]
    /// read the state, `inet <name>` is (re)created out of band as an empty
    /// table carrying `userdata` (replacing any same-named table), bumping
    /// the ruleset generation — a concurrent replacement racing the
    /// caller's probe-then-commit.
    pub fn reseed_table_after_next_probe(&self, name: &str, userdata: Option<Vec<u8>>) {
        self.reseed_table_after_probes(1, name, userdata);
    }

    /// R6: like [`Self::reseed_table_after_next_probe`], but the re-seed
    /// happens right after the `nth` (1-based) upcoming successful
    /// [`NftBackend::probe_table_owner`] call — e.g. between a later
    /// stage's pre-commit probe and its generation-pinned commit.
    pub fn reseed_table_after_probes(&self, nth: usize, name: &str, userdata: Option<Vec<u8>>) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in 1..nth {
            guard.after_probe_reseed.push_back(None);
        }
        guard
            .after_probe_reseed
            .push_back(Some((name.to_owned(), userdata)));
    }

    /// R5: how many [`NftBackend::apply_transaction_at_genid`] calls were
    /// rejected with `ERESTART` because the generation had moved on.
    #[must_use]
    pub fn pinned_genid_conflicts(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pinned_conflicts
    }

    /// Returns a cloned snapshot of the current in-memory kernel table state.
    #[must_use]
    pub fn state_snapshot(&self) -> FakeNftState {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.state.clone()
    }

    /// Returns all committed batch records in chronological order.
    #[must_use]
    pub fn history(&self) -> Vec<FakeBatchRecord> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.history.clone()
    }

    /// Returns the number of committed batches so far.
    #[must_use]
    pub fn batch_count(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.history.len()
    }

    /// Returns the most recently committed batch record, if any.
    #[must_use]
    pub fn last_batch(&self) -> Option<FakeBatchRecord> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.history.last().cloned()
    }

    /// Simulates an out-of-band external table deletion (to exercise real `ENOENT` desync recovery).
    pub fn simulate_external_delete_table(&self, family: u8, name: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.state.tables.remove(&(family, name.to_owned()));
        guard.state.genid = guard.state.genid.wrapping_add(1);
    }
}

impl FakeNftBackend {
    /// Shared commit path: `pinned` is `Some(genid)` for
    /// [`NftBackend::apply_transaction_at_genid`] (no retry, `ERESTART` on
    /// a moved generation), `None` for the retrying
    /// [`NftBackend::apply_transaction`].
    fn commit_fake(
        &self,
        txn: &NftTransaction,
        pinned: Option<u32>,
    ) -> Result<CommitStats, NftError> {
        if txn.is_empty() {
            return Ok(CommitStats::default());
        }
        let (elements_added, elements_removed) = txn.element_counts();
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut retries = 0usize;

        loop {
            if let Some(Some(injected)) = guard.injected_errors.pop_front() {
                if pinned.is_none()
                    && injected.is_genid_conflict()
                    && retries < guard.max_genid_retries
                {
                    retries += 1;
                    continue;
                }
                return Err(injected);
            }
            if let Some(genid) = pinned {
                if genid != guard.state.genid {
                    guard.pinned_conflicts += 1;
                    return Err(NftError::kernel(
                        ERRNO_ERESTART,
                        "FakeNftBackend::apply_transaction_at_genid",
                        format!(
                            "batch pinned to genid {genid}, live genid {}",
                            guard.state.genid
                        ),
                    ));
                }
            }
            // Always verify full wire encoding succeeds, stays within max_datagram_bytes,
            // and is framed as a complete `NFNL_MSG_BATCH_BEGIN..END` datagram!
            let finalized = txn.encode(Some(guard.state.genid))?;
            let wire_bytes = finalized.wire.len();
            let max_dgram = guard.max_datagram_bytes;
            if wire_bytes > max_dgram {
                drop(guard);
                return Err(err_oversized_fake_batch(wire_bytes, max_dgram));
            }
            let headers = decode_batch_headers(&finalized.wire)?;
            let valid_framing = headers.first().map(|h| h.msg_type) == Some(NFNL_MSG_BATCH_BEGIN)
                && headers.last().map(|h| h.msg_type) == Some(NFNL_MSG_BATCH_END);
            if !valid_framing {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "FakeNftBackend::apply_transaction",
                    "batch datagram must begin with NFNL_MSG_BATCH_BEGIN and end with NFNL_MSG_BATCH_END",
                ));
            }

            // Apply atomically onto a clone; commit only if every op succeeds.
            let caps = guard.caps;
            let mut staged = guard.state.clone();
            apply_ops_to_fake_state(&mut staged, &txn.ops, caps)?;
            staged.genid = staged.genid.wrapping_add(1);

            let new_genid = staged.genid;
            guard.state = staged;
            guard.history.push(FakeBatchRecord {
                genid: new_genid,
                ops: txn.len(),
                elements_added,
                elements_removed,
                wire_bytes,
                wire: finalized.wire,
                transaction: txn.clone(),
            });
            if guard.ambiguous_after_commit > 0 {
                guard.ambiguous_after_commit -= 1;
                return Err(NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    "FakeNftBackend::apply_transaction",
                    "simulated lost ACK after commit",
                ));
            }

            return Ok(CommitStats {
                ops: txn.len(),
                elements_added,
                elements_removed,
                wire_bytes,
                retries,
            });
        }
    }
}

impl NftBackend for FakeNftBackend {
    fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
        self.commit_fake(txn, None)
    }

    fn apply_transaction_at_genid(
        &self,
        txn: &NftTransaction,
        genid: u32,
    ) -> Result<CommitStats, NftError> {
        self.commit_fake(txn, Some(genid))
    }

    fn get_genid(&self) -> Result<u32, NftError> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.state.genid)
    }

    fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let family = guard.caps.table_family;
        let Some(tbl) = guard.state.tables.get(&(family, table.to_owned())) else {
            return Ok(TableInventory::default());
        };
        let mut base_chains = Vec::new();
        let mut regular_chains = Vec::new();
        for (name, ch) in &tbl.chains {
            if ch.hook.is_some() {
                base_chains.push(name.clone());
            } else {
                regular_chains.push(name.clone());
            }
        }
        let sets: Vec<String> = tbl.sets.keys().cloned().collect();
        Ok(TableInventory {
            base_chains,
            regular_chains,
            sets,
        })
    }

    fn list_set_keys(&self, table: &str, set: &str) -> Result<Vec<Vec<u8>>, NftError> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let family = guard.caps.table_family;
        Ok(guard
            .state
            .tables
            .get(&(family, table.to_owned()))
            .and_then(|t| t.sets.get(set))
            .map(|s| s.elements.keys().cloned().collect())
            .unwrap_or_default())
    }

    fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(Some(err)) = guard.probe_errors.pop_front() {
            return Err(err);
        }
        let family = guard.caps.table_family;
        let probe = guard.state.tables.get(&(family, table.to_owned())).map_or(
            TableOwnerProbe::Absent,
            |t| TableOwnerProbe::Present {
                userdata: t.userdata.clone(),
            },
        );
        if let Some(Some((name, userdata))) = guard.after_probe_reseed.pop_front() {
            guard.state.tables.insert(
                (family, name),
                FakeTableState {
                    family,
                    userdata,
                    ..FakeTableState::default()
                },
            );
            guard.state.genid = guard.state.genid.wrapping_add(1);
        }
        Ok(probe)
    }

    fn max_datagram_bytes(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.max_datagram_bytes
    }

    fn capabilities(&self) -> NftCapabilities {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.caps
    }

    fn fallback_local_ipv4_addrs(&self) -> Vec<Ipv4Addr> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.local_ipv4_addrs.clone()
    }
}

#[cold]
#[inline(never)]
fn err_oversized_fake_batch(wire_bytes: usize, max_datagram_bytes: usize) -> NftError {
    NftError::new(
        NftErrorKind::InvalidInput,
        "FakeNftBackend::apply_transaction",
        format!("batch wire size {wire_bytes} exceeds max_datagram_bytes {max_datagram_bytes}"),
    )
}

fn validate_fake_op_caps(op: &NftOp, caps: NftCapabilities) -> Result<(), NftError> {
    let op_family = match op {
        NftOp::AddTable { family, .. }
        | NftOp::CreateTableExclusive { family, .. }
        | NftOp::DeleteTable { family, .. }
        | NftOp::AddBaseChain { family, .. }
        | NftOp::AddRegularChain { family, .. }
        | NftOp::DeleteChain { family, .. }
        | NftOp::FlushChain { family, .. }
        | NftOp::AddSet { family, .. }
        | NftOp::DeleteSet { family, .. }
        | NftOp::FlushSet { family, .. }
        | NftOp::AddSetElems { family, .. }
        | NftOp::DeleteSetElems { family, .. }
        | NftOp::AddRule { family, .. } => *family,
    };
    if caps.table_family == NFPROTO_IPV4 && op_family != NFPROTO_IPV4 {
        return Err(NftError::kernel(
            ERRNO_EOPNOTSUPP,
            "fake nftables family check",
            format!("table family {op_family} not supported on IPv4-only backend"),
        ));
    }
    if let NftOp::AddRule { exprs, .. } = op {
        for expr in exprs {
            match expr {
                NftExpr::Numgen { .. } if !caps.numgen => {
                    return Err(NftError::kernel(
                        ERRNO_ENOENT,
                        "fake nftables expr check",
                        "nft_numgen not available",
                    ));
                }
                NftExpr::Fib { .. } if !caps.fib => {
                    return Err(NftError::kernel(
                        ERRNO_ENOENT,
                        "fake nftables expr check",
                        "nft_fib not available",
                    ));
                }
                NftExpr::Reject { .. } if !caps.reject => {
                    return Err(NftError::kernel(
                        ERRNO_ENOENT,
                        "fake nftables expr check",
                        "nft_reject not available",
                    ));
                }
                NftExpr::Reject {
                    reject_type: NFT_REJECT_ICMPX_UNREACH,
                    ..
                } if caps.table_family == NFPROTO_IPV4 => {
                    return Err(NftError::kernel(
                        ERRNO_EINVAL,
                        "fake nftables expr check",
                        "NFT_REJECT_ICMPX_UNREACH requires NFPROTO_INET table",
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn apply_ops_to_fake_state(
    state: &mut FakeNftState,
    ops: &[NftOp],
    caps: NftCapabilities,
) -> Result<(), NftError> {
    for op in ops {
        validate_fake_op_caps(op, caps)?;
        apply_one_fake_op(state, op)?;
    }
    Ok(())
}

/// `NLM_F_CREATE | NLM_F_EXCL` `NEWTABLE`: `EEXIST` on any same-named table.
fn fake_create_table_exclusive(
    state: &mut FakeNftState,
    family: u8,
    name: &str,
    owner: &[u8],
) -> Result<(), NftError> {
    validate_nft_name("table", name)?;
    let key = (family, name.to_owned());
    if state.tables.contains_key(&key) {
        return Err(NftError::kernel(
            ERRNO_EEXIST,
            format!("NEWTABLE(excl) {name}"),
            "table already exists",
        ));
    }
    state.tables.insert(
        key,
        FakeTableState {
            family,
            userdata: Some(owner.to_vec()),
            ..FakeTableState::default()
        },
    );
    Ok(())
}

fn apply_one_fake_op(state: &mut FakeNftState, op: &NftOp) -> Result<(), NftError> {
    match op {
        NftOp::AddTable { family, name } => {
            validate_nft_name("table", name)?;
            state
                .tables
                .entry((*family, name.clone()))
                .or_insert_with(|| FakeTableState {
                    family: *family,
                    chains: BTreeMap::new(),
                    sets: BTreeMap::new(),
                    userdata: None,
                });
        }
        NftOp::CreateTableExclusive {
            family,
            name,
            owner,
        } => fake_create_table_exclusive(state, *family, name, owner)?,
        NftOp::DeleteTable { family, name } => {
            validate_nft_name("table", name)?;
            if state.tables.remove(&(*family, name.clone())).is_none() {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("DELTABLE {name}"),
                    "table does not exist",
                ));
            }
        }
        NftOp::AddBaseChain {
            family,
            table,
            name,
            hook,
        } => {
            let tbl = get_table_mut(state, *family, table, "NEWCHAIN")?;
            // Match Linux `nf_tables_newchain` (NLM_F_CREATE without NLM_F_EXCL):
            // idempotent if the base chain already exists, preserving its existing rules!
            tbl.chains
                .entry(name.clone())
                .and_modify(|ch| {
                    ch.hook = Some(hook.clone());
                })
                .or_insert_with(|| FakeChainState {
                    hook: Some(hook.clone()),
                    rules: Vec::new(),
                });
        }
        NftOp::AddRegularChain {
            family,
            table,
            name,
        } => {
            let tbl = get_table_mut(state, *family, table, "NEWCHAIN")?;
            if tbl.chains.contains_key(name) {
                return Err(NftError::kernel(
                    ERRNO_EEXIST,
                    format!("NEWCHAIN {table}.{name}"),
                    "chain already exists",
                ));
            }
            tbl.chains.insert(
                name.clone(),
                FakeChainState {
                    hook: None,
                    rules: Vec::new(),
                },
            );
        }
        NftOp::DeleteChain {
            family,
            table,
            name,
        } => {
            let tbl = get_table_mut(state, *family, table, "DELCHAIN")?;
            if !tbl.chains.contains_key(name) {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("DELCHAIN {table}.{name}"),
                    "chain does not exist",
                ));
            }
            if is_chain_referenced(tbl, name) {
                return Err(NftError::kernel(
                    ERRNO_EBUSY,
                    format!("DELCHAIN {table}.{name}"),
                    "chain is still referenced by a rule or verdict map",
                ));
            }
            tbl.chains.remove(name);
        }
        NftOp::FlushChain {
            family,
            table,
            chain,
        } => {
            let tbl = get_table_mut(state, *family, table, "FLUSHRULE")?;
            let Some(ch) = tbl.chains.get_mut(chain) else {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("FLUSHRULE {table}.{chain}"),
                    "chain does not exist",
                ));
            };
            ch.rules.clear();
        }
        other => apply_one_fake_set_or_rule_op(state, other)?,
    }
    Ok(())
}

fn apply_one_fake_set_or_rule_op(state: &mut FakeNftState, op: &NftOp) -> Result<(), NftError> {
    match op {
        NftOp::AddSet {
            family,
            table,
            spec,
        } => {
            let tbl = get_table_mut(state, *family, table, "NEWSET")?;
            if tbl.sets.contains_key(&spec.name) {
                return Err(NftError::kernel(
                    ERRNO_EEXIST,
                    format!("NEWSET {table}.{}", spec.name),
                    "set already exists",
                ));
            }
            tbl.sets.insert(
                spec.name.clone(),
                FakeSetState {
                    spec: spec.clone(),
                    elements: BTreeMap::new(),
                },
            );
        }
        NftOp::DeleteSet {
            family,
            table,
            name,
        } => {
            let tbl = get_table_mut(state, *family, table, "DELSET")?;
            if !tbl.sets.contains_key(name) {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("DELSET {table}.{name}"),
                    "set does not exist",
                ));
            }
            if is_set_referenced(tbl, name) {
                return Err(NftError::kernel(
                    ERRNO_EBUSY,
                    format!("DELSET {table}.{name}"),
                    "set is still referenced by a chain rule",
                ));
            }
            tbl.sets.remove(name);
        }
        NftOp::AddSetElems {
            family,
            table,
            set,
            elems,
        } => {
            let tbl = get_table_mut(state, *family, table, "NEWSETELEM")?;
            let Some(s) = tbl.sets.get_mut(set) else {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("NEWSETELEM {table}.{set}"),
                    "set does not exist",
                ));
            };
            for elem in elems {
                s.elements.insert(elem.key.to_vec(), elem.data.clone());
            }
        }
        NftOp::DeleteSetElems {
            family,
            table,
            set,
            keys,
        } => {
            let tbl = get_table_mut(state, *family, table, "DELSETELEM")?;
            let Some(s) = tbl.sets.get_mut(set) else {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("DELSETELEM {table}.{set}"),
                    "set does not exist",
                ));
            };
            for key in keys {
                if s.elements.remove(key.as_slice()).is_none() {
                    return Err(NftError::kernel(
                        ERRNO_ENOENT,
                        format!("DELSETELEM {table}.{set}"),
                        "element key does not exist",
                    ));
                }
            }
        }
        NftOp::FlushSet { family, table, set } => {
            let tbl = get_table_mut(state, *family, table, "FLUSHSET")?;
            let Some(s) = tbl.sets.get_mut(set) else {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("FLUSHSET {table}.{set}"),
                    "set does not exist",
                ));
            };
            s.elements.clear();
        }
        NftOp::AddRule {
            family,
            table,
            chain,
            exprs,
        } => {
            let tbl = get_table_mut(state, *family, table, "NEWRULE")?;
            let Some(ch) = tbl.chains.get_mut(chain) else {
                return Err(NftError::kernel(
                    ERRNO_ENOENT,
                    format!("NEWRULE {table}.{chain}"),
                    "chain does not exist",
                ));
            };
            ch.rules.push(exprs.clone());
        }
        _ => {}
    }
    Ok(())
}

fn is_chain_referenced(tbl: &FakeTableState, target: &str) -> bool {
    for (cname, ch) in &tbl.chains {
        if cname == target {
            continue;
        }
        for rule in &ch.rules {
            if rule.iter().any(|expr| {
                matches!(
                    expr,
                    NftExpr::ImmediateVerdict { chain: Some(c), .. } if c == target
                )
            }) {
                return true;
            }
        }
    }
    for set in tbl.sets.values() {
        if set.elements.values().any(|data| {
            matches!(
                data,
                SetElemData::Verdict { chain: Some(c), .. } if c == target
            )
        }) {
            return true;
        }
    }
    false
}

fn is_set_referenced(tbl: &FakeTableState, target: &str) -> bool {
    for ch in tbl.chains.values() {
        for rule in &ch.rules {
            if rule.iter().any(|expr| {
                matches!(
                    expr,
                    NftExpr::Lookup { set, .. } | NftExpr::Dynset { set, .. } if set == target
                )
            }) {
                return true;
            }
        }
    }
    false
}

fn get_table_mut<'a>(
    state: &'a mut FakeNftState,
    family: u8,
    table: &str,
    op_label: &str,
) -> Result<&'a mut FakeTableState, NftError> {
    state
        .tables
        .get_mut(&(family, table.to_owned()))
        .ok_or_else(|| {
            NftError::kernel(
                ERRNO_ENOENT,
                format!("{op_label} {table}"),
                "table does not exist",
            )
        })
}
