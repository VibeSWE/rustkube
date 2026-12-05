//! [`NftBackend`] trait with [`NetlinkNftBackend`] (Linux `AF_NETLINK`
//! `NETLINK_NETFILTER`) and [`FakeNftBackend`] (deterministic in-memory
//! transactional verifier).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustix::fd::OwnedFd;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::conntrack::{ConntrackCleaner, NetlinkConntrackCleaner};
pub use crate::error::CommitStats;
use crate::error::{
    ERRNO_EAGAIN, ERRNO_EBUSY, ERRNO_EEXIST, ERRNO_ENOENT, ERRNO_ERESTART, NftError, NftErrorKind,
};
use crate::transaction::{NftOp, NftTransaction};
use crate::wire::{
    BaseChainHook, BatchAckOutcome, DEFAULT_MAX_NETLINK_DATAGRAM_BYTES, NFNL_MSG_BATCH_BEGIN,
    NFNL_MSG_BATCH_END, NFPROTO_INET, NftExpr, SetElemData, SetSpec, TableOwnerProbe,
    decode_batch_headers, encode_getchain_dump_request, encode_getgen_request,
    encode_getset_dump_request, encode_gettable_dump_request, parse_batch_ack,
    parse_chain_dump_datagram, parse_genid_reply, parse_set_dump_datagram,
    parse_table_dump_datagram, validate_nft_name,
};

/// Default `SO_RCVTIMEO` bound applied to `NETLINK_NETFILTER` sockets.
pub const NFNETLINK_RECV_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of generation-ID conflict retries before returning the error.
pub const DEFAULT_MAX_GENID_RETRIES: usize = 3;

/// Upper bound on non-blocking drain reads after an aborted kernel batch.
const MAX_ABORT_DRAIN_READS: usize = 512;

/// Inventory of chains and named sets currently present in an `inet <table>` table,
/// returned by [`NftBackend::list_table_objects`] to allocate collision-free generations
/// and clean up stale objects left behind by a prior process instance.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TableInventory {
    /// Hooked base chain names present in the table.
    pub base_chains: Vec<String>,
    /// Regular (non-base) chain names present in the table.
    pub regular_chains: Vec<String>,
    /// Named set/map names present in the table.
    pub sets: Vec<String>,
}

impl TableInventory {
    /// Returns `true` when the table does not exist or contains no chains or sets.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.base_chains.is_empty() && self.regular_chains.is_empty() && self.sets.is_empty()
    }
}

/// Transactional `nf_tables` backend abstraction.
pub trait NftBackend: Send + Sync {
    /// Atomically applies `txn` as ONE single `NFNL_MSG_BATCH_BEGIN..END` datagram.
    ///
    /// Rejects any transaction whose encoded wire size exceeds [`Self::max_datagram_bytes`]
    /// with [`NftErrorKind::InvalidInput`] rather than repacking or splitting an atomic batch.
    fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError>;

    /// Queries the current `nf_tables` ruleset generation ID.
    fn get_genid(&self) -> Result<u32, NftError>;

    /// Lists all chains and named sets currently present in `inet <table>`.
    ///
    /// Returns an empty [`TableInventory`] when `table` does not exist (`ENOENT`).
    fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError>;

    /// R4 P1-3: whether `inet <table>` exists and, if so, its
    /// `NFTA_TABLE_USERDATA` owner marker (`NFT_MSG_GETTABLE`).
    ///
    /// R5 P1-2: required — every backend must answer it, because the
    /// applier propagates a failed probe and never programs (or deletes) a
    /// table whose ownership it could not read.
    fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError>;

    /// R5 P1-1: applies `txn` as ONE batch pinned to ruleset generation
    /// `genid` (`NFNL_BATCH_GENID`) with **no** internal genid retry: when
    /// the live generation is no longer `genid` the kernel rejects the
    /// whole batch with `ERESTART` ([`NftError::is_genid_conflict`]) and
    /// nothing is applied. Callers read `genid` *before* the checks that
    /// justify `txn`, so any concurrent ruleset change after that read
    /// rejects the batch.
    ///
    /// The default (a backend that cannot pin) fails closed with
    /// [`NftErrorKind::Unsupported`] and applies nothing.
    fn apply_transaction_at_genid(
        &self,
        txn: &NftTransaction,
        genid: u32,
    ) -> Result<CommitStats, NftError> {
        let _ = (txn, genid);
        Err(NftError::new(
            NftErrorKind::Unsupported,
            "apply_transaction_at_genid",
            "backend cannot pin a batch to a ruleset generation",
        ))
    }

    /// Maximum wire bytes per self-contained `NFNL_MSG_BATCH_BEGIN..END` datagram.
    fn max_datagram_bytes(&self) -> usize {
        DEFAULT_MAX_NETLINK_DATAGRAM_BYTES
    }

    /// Returns the default [`ConntrackCleaner`] associated with this backend, if any.
    ///
    /// [`NetlinkNftBackend`] opens a live [`NetlinkConntrackCleaner`] by default;
    /// [`FakeNftBackend`] returns `Ok(None)` so tests can inject a [`crate::FakeConntrackCleaner`].
    fn default_conntrack_cleaner(&self) -> Result<Option<Box<dyn ConntrackCleaner>>, NftError> {
        Ok(None)
    }
}

impl<B: NftBackend + ?Sized> NftBackend for Arc<B> {
    fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
        (**self).apply_transaction(txn)
    }

    fn get_genid(&self) -> Result<u32, NftError> {
        (**self).get_genid()
    }

    fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
        (**self).list_table_objects(table)
    }

    fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
        (**self).probe_table_owner(table)
    }

    fn apply_transaction_at_genid(
        &self,
        txn: &NftTransaction,
        genid: u32,
    ) -> Result<CommitStats, NftError> {
        (**self).apply_transaction_at_genid(txn, genid)
    }

    fn max_datagram_bytes(&self) -> usize {
        (**self).max_datagram_bytes()
    }

    fn default_conntrack_cleaner(&self) -> Result<Option<Box<dyn ConntrackCleaner>>, NftError> {
        (**self).default_conntrack_cleaner()
    }
}

/// Preferred socket send/receive buffer size (`2 MiB`) requested on `NETLINK_NETFILTER`.
const PREFERRED_NETLINK_BUF_BYTES: usize = 2 * 1024 * 1024;

/// Real Linux `AF_NETLINK` `NETLINK_NETFILTER` transactional `nf_tables` backend.
///
/// Uses pure-Rust netlink framing via `rustix` (zero `unsafe`, zero `libnftnl`,
/// zero `nft` subprocesses) with complete single-datagram `NFNL_MSG_BATCH_BEGIN..END`
/// commits (NEVER splitting a single batch across multiple `send()` calls, because Linux
/// `net/netfilter/nfnetlink.c` processes each datagram independently!), `BATCH_END`-only
/// `NLM_F_ACK` verification, prompt abort detection + `MSG_DONTWAIT` drain, ambiguous
/// post-`send` commit detection, and optimistic generation-ID conflict retry.
pub struct NetlinkNftBackend {
    sock: Mutex<OwnedFd>,
    use_genid_guard: bool,
    max_genid_retries: usize,
    max_datagram_bytes: usize,
}

impl NetlinkNftBackend {
    /// Opens and binds a `NETLINK_NETFILTER` raw socket in the current netns
    /// with a bounded `SO_RCVTIMEO` timeout and tuned `SO_SNDBUF`/`SO_RCVBUF`.
    pub fn open() -> Result<Self, NftError> {
        let sock = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(rustix::net::netlink::NETFILTER),
        )
        .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "open NETLINK_NETFILTER"))?;

        sockopt::set_socket_timeout(&sock, Timeout::Recv, Some(NFNETLINK_RECV_TIMEOUT)).map_err(
            |e| NftError::from_os_errno(e, NftErrorKind::Io, "set NETLINK_NETFILTER SO_RCVTIMEO"),
        )?;

        // Best-effort buffer sizing so large multi-datagram batches never hit ENOBUFS/EMSGSIZE.
        let _ = sockopt::set_socket_send_buffer_size(&sock, PREFERRED_NETLINK_BUF_BYTES).ok();
        let _ = sockopt::set_socket_recv_buffer_size(&sock, PREFERRED_NETLINK_BUF_BYTES).ok();

        let max_datagram_bytes = match sockopt::socket_send_buffer_size(&sock) {
            Ok(actual) if actual >= 32 * 1024 => {
                (actual / 2).clamp(16 * 1024, DEFAULT_MAX_NETLINK_DATAGRAM_BYTES)
            }
            Ok(actual) => actual.saturating_sub(4096).max(4096),
            Err(_) => DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
        };

        let addr = SocketAddrNetlink::new(0, 0);
        rustix::net::bind(&sock, &addr)
            .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "bind NETLINK_NETFILTER"))?;

        Ok(Self {
            sock: Mutex::new(sock),
            use_genid_guard: true,
            max_genid_retries: DEFAULT_MAX_GENID_RETRIES,
            max_datagram_bytes,
        })
    }

    /// Configures whether to attach `NFNL_BATCH_GENID` and retry on conflict.
    #[must_use]
    pub const fn with_genid_guard(mut self, enabled: bool, max_retries: usize) -> Self {
        self.use_genid_guard = enabled;
        self.max_genid_retries = max_retries;
        self
    }

    /// Returns the maximum netlink `send()` datagram size enforced by this socket.
    #[inline]
    #[must_use]
    pub const fn max_datagram_bytes(&self) -> usize {
        self.max_datagram_bytes
    }

    fn send_exact(
        sock: &OwnedFd,
        msg: &[u8],
        ctx: &str,
        ambiguous_on_err: bool,
    ) -> Result<(), NftError> {
        let err_kind = if ambiguous_on_err {
            NftErrorKind::AmbiguousCommit
        } else {
            NftErrorKind::Io
        };
        let sent = rustix::net::send(sock, msg, SendFlags::empty())
            .map_err(|e| NftError::from_os_errno(e, err_kind, ctx))?;
        if sent != msg.len() {
            return Err(NftError::new(
                err_kind,
                ctx,
                format!("short netlink send: sent {sent} of {} bytes", msg.len()),
            ));
        }
        Ok(())
    }

    fn get_genid_locked(sock: &OwnedFd) -> Result<u32, NftError> {
        let (req, seq) = encode_getgen_request()?;
        Self::send_exact(sock, &req, "NFT_MSG_GETGEN send", false)?;
        let mut recv_buf = vec![0u8; 4096];
        loop {
            let (n, _) =
                rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty()).map_err(|e| {
                    NftError::new(NftErrorKind::Io, "NFT_MSG_GETGEN recv", e.to_string())
                })?;
            if n == 0 {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "NFT_MSG_GETGEN recv",
                    "unexpected EOF",
                ));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            if let Some(genid) = parse_genid_reply(slice, seq)? {
                return Ok(genid);
            }
        }
    }

    fn dump_table_chains_locked(
        sock: &OwnedFd,
        table: &str,
    ) -> Result<Vec<(String, bool)>, NftError> {
        let (req, seq) = encode_getchain_dump_request(NFPROTO_INET, table)?;
        Self::send_exact(sock, &req, "NFT_MSG_GETCHAIN send", false)?;
        let mut chains = Vec::new();
        let mut recv_buf = vec![0u8; 32_768];
        loop {
            let (n, _) =
                rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty()).map_err(|e| {
                    NftError::from_os_errno(e, NftErrorKind::Io, "NFT_MSG_GETCHAIN recv")
                })?;
            if n == 0 {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "NFT_MSG_GETCHAIN recv",
                    "unexpected EOF before NLMSG_DONE",
                ));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            match parse_chain_dump_datagram(slice, seq, table, &mut chains) {
                Ok(true) => return Ok(chains),
                Ok(false) => {}
                Err(err)
                    if err.kind()
                        == NftErrorKind::Kernel {
                            errno: ERRNO_ENOENT,
                        } =>
                {
                    return Ok(Vec::new());
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// R4 P1-3: `NFT_MSG_GETTABLE` dump of `inet`, reduced to `table`'s
    /// presence and owner marker. Any netlink error (including `ENOENT`)
    /// is an `Err`, never [`TableOwnerProbe::Absent`].
    fn dump_table_owner_locked(sock: &OwnedFd, table: &str) -> Result<TableOwnerProbe, NftError> {
        validate_nft_name("table", table)?;
        let (req, seq) = encode_gettable_dump_request(NFPROTO_INET)?;
        Self::send_exact(sock, &req, "NFT_MSG_GETTABLE send", false)?;
        let mut probe = TableOwnerProbe::Absent;
        let mut recv_buf = vec![0u8; 32_768];
        loop {
            let (n, _) =
                rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty()).map_err(|e| {
                    NftError::from_os_errno(e, NftErrorKind::Io, "NFT_MSG_GETTABLE recv")
                })?;
            if n == 0 {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "NFT_MSG_GETTABLE recv",
                    "unexpected EOF before NLMSG_DONE",
                ));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            // R7 P1-1: `Absent` is reported ONLY after a complete,
            // successful family-wide dump (`NLMSG_DONE`) lacking `table`.
            // A family-wide `GETTABLE` dump never legitimately fails with
            // `ENOENT`, so every kernel error — `ENOENT` included — is
            // propagated: mistaking a failed dump for "absent" would let a
            // caller recreate or forget a table it never saw.
            if parse_table_dump_datagram(slice, seq, table, &mut probe)? {
                return Ok(probe);
            }
        }
    }

    fn dump_table_sets_locked(sock: &OwnedFd, table: &str) -> Result<Vec<String>, NftError> {
        let (req, seq) = encode_getset_dump_request(NFPROTO_INET, table)?;
        Self::send_exact(sock, &req, "NFT_MSG_GETSET send", false)?;
        let mut sets = Vec::new();
        let mut recv_buf = vec![0u8; 32_768];
        loop {
            let (n, _) = rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty())
                .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "NFT_MSG_GETSET recv"))?;
            if n == 0 {
                return Err(NftError::new(
                    NftErrorKind::Protocol,
                    "NFT_MSG_GETSET recv",
                    "unexpected EOF before NLMSG_DONE",
                ));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            match parse_set_dump_datagram(slice, seq, table, &mut sets) {
                Ok(true) => return Ok(sets),
                Ok(false) => {}
                Err(err)
                    if err.kind()
                        == NftErrorKind::Kernel {
                            errno: ERRNO_ENOENT,
                        } =>
                {
                    return Ok(Vec::new());
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn list_table_objects_locked(
        &self,
        sock: &OwnedFd,
        table: &str,
    ) -> Result<TableInventory, NftError> {
        let mut retries = 0usize;
        loop {
            let chains = match Self::dump_table_chains_locked(sock, table) {
                Ok(c) => c,
                Err(err)
                    if err.kind()
                        == NftErrorKind::Kernel {
                            errno: ERRNO_EAGAIN,
                        }
                        && retries < self.max_genid_retries =>
                {
                    retries += 1;
                    continue;
                }
                Err(err) => return Err(err),
            };
            let sets = match Self::dump_table_sets_locked(sock, table) {
                Ok(s) => s,
                Err(err)
                    if err.kind()
                        == NftErrorKind::Kernel {
                            errno: ERRNO_EAGAIN,
                        }
                        && retries < self.max_genid_retries =>
                {
                    retries += 1;
                    continue;
                }
                Err(err) => return Err(err),
            };

            let mut base_chains = Vec::new();
            let mut regular_chains = Vec::new();
            for (name, is_base) in chains {
                if is_base {
                    base_chains.push(name);
                } else {
                    regular_chains.push(name);
                }
            }
            base_chains.sort_unstable();
            base_chains.dedup();
            regular_chains.sort_unstable();
            regular_chains.dedup();
            let mut sets = sets;
            sets.sort_unstable();
            sets.dedup();
            return Ok(TableInventory {
                base_chains,
                regular_chains,
                sets,
            });
        }
    }

    fn commit_once_locked(
        sock: &OwnedFd,
        txn: &NftTransaction,
        expected_genid: Option<u32>,
        max_datagram_bytes: usize,
        ambiguous_on_send_err: bool,
    ) -> Result<usize, NftError> {
        let finalized = txn.encode(expected_genid)?;
        let wire_len = finalized.wire.len();
        if wire_len > max_datagram_bytes {
            return Err(NftError::new(
                if ambiguous_on_send_err {
                    NftErrorKind::AmbiguousCommit
                } else {
                    NftErrorKind::InvalidInput
                },
                "nft batch send",
                format!(
                    "single atomic batch wire size {wire_len} exceeds max_datagram_bytes {max_datagram_bytes}"
                ),
            ));
        }

        // Send the ENTIRE `NFNL_MSG_BATCH_BEGIN..END` batch in ONE single `send()` datagram!
        // Linux `net/netfilter/nfnetlink.c:575` processes each `send()` datagram independently
        // and aborts any batch missing `NFNL_MSG_BATCH_END`.
        Self::send_exact(
            sock,
            &finalized.wire,
            "nft batch send",
            ambiguous_on_send_err,
        )?;

        let mut recv_buf = vec![0u8; 32_768];
        let mut first_err: Option<NftError> = None;

        loop {
            // Post-`send` receive failure: kernel may already have committed the batch!
            let (n, _) =
                rustix::net::recv(sock, &mut recv_buf, RecvFlags::empty()).map_err(|e| {
                    NftError::new(
                        NftErrorKind::AmbiguousCommit,
                        "nft batch recv",
                        e.to_string(),
                    )
                })?;
            if n == 0 {
                return Err(NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    "nft batch recv",
                    "unexpected EOF while awaiting batch ACK",
                ));
            }
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            let outcome = parse_batch_ack(
                slice,
                finalized.begin_seq,
                finalized.end_seq,
                &finalized.msg_labels,
                &mut first_err,
            )
            .map_err(|e| {
                NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    "nft batch ack decode",
                    e.to_string(),
                )
            })?;
            match outcome {
                BatchAckOutcome::Complete => {
                    return match first_err {
                        Some(err) => Err(err),
                        None => Ok(wire_len),
                    };
                }
                BatchAckOutcome::Aborted => {
                    Self::drain_aborted(
                        sock,
                        finalized.begin_seq,
                        finalized.end_seq,
                        &finalized.msg_labels,
                        &mut first_err,
                        &mut recv_buf,
                    );
                    return Err(first_err.unwrap_or_else(|| {
                        NftError::new(
                            NftErrorKind::AmbiguousCommit,
                            "nft batch commit",
                            "batch aborted without kernel errno",
                        )
                    }));
                }
                BatchAckOutcome::Pending => {}
            }
        }
    }

    fn drain_aborted(
        sock: &OwnedFd,
        begin_seq: u32,
        end_seq: u32,
        labels: &[(u32, String)],
        first_err: &mut Option<NftError>,
        recv_buf: &mut [u8],
    ) {
        for _ in 0..MAX_ABORT_DRAIN_READS {
            match rustix::net::recv(sock, &mut *recv_buf, RecvFlags::DONTWAIT) {
                Ok((n, _)) if n > 0 => {
                    let slice = recv_buf.get(..n).unwrap_or(recv_buf);
                    if matches!(
                        parse_batch_ack(slice, begin_seq, end_seq, labels, first_err),
                        Ok(BatchAckOutcome::Complete) | Err(_)
                    ) {
                        break;
                    }
                }
                Err(rustix::io::Errno::INTR) => continue,
                Ok(_) | Err(_) => break,
            }
        }
    }
    fn commit_single_with_retry_locked(
        &self,
        sock: &OwnedFd,
        txn: &NftTransaction,
        prior_batches_committed: bool,
    ) -> Result<(usize, usize), NftError> {
        let mut retries = 0usize;
        loop {
            let genid = if self.use_genid_guard {
                Some(Self::get_genid_locked(sock).map_err(|err| {
                    if prior_batches_committed {
                        NftError::new(
                            NftErrorKind::AmbiguousCommit,
                            "NFT_MSG_GETGEN after prior staged batch",
                            err.to_string(),
                        )
                    } else {
                        err
                    }
                })?)
            } else {
                None
            };
            match Self::commit_once_locked(
                sock,
                txn,
                genid,
                self.max_datagram_bytes,
                prior_batches_committed,
            ) {
                Ok(wire_bytes) => return Ok((wire_bytes, retries)),
                Err(err) if err.is_genid_conflict() && retries < self.max_genid_retries => {
                    retries += 1;
                }
                Err(err) => {
                    if prior_batches_committed && !err.is_ambiguous_commit() {
                        return Err(NftError::new(
                            NftErrorKind::AmbiguousCommit,
                            err.context().to_owned(),
                            err.detail().to_owned(),
                        ));
                    }
                    return Err(err);
                }
            }
        }
    }
}

impl NftBackend for NetlinkNftBackend {
    fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
        if txn.is_empty() {
            return Ok(CommitStats::default());
        }
        // Verify the pre-packed atomic batch fits in ONE single netlink datagram before
        // touching the socket — NEVER repack or split an atomic batch across datagrams!
        let probe = txn.encode(self.use_genid_guard.then_some(0))?;
        if probe.wire.len() > self.max_datagram_bytes {
            return Err(NftError::new(
                NftErrorKind::InvalidInput,
                "NetlinkNftBackend::apply_transaction",
                format!(
                    "atomic batch wire size {} exceeds max_datagram_bytes {}",
                    probe.wire.len(),
                    self.max_datagram_bytes
                ),
            ));
        }

        let (elements_added, elements_removed) = txn.element_counts();
        let sock = self.sock.lock().unwrap_or_else(PoisonError::into_inner);
        let (wire_bytes, retries) = self.commit_single_with_retry_locked(&sock, txn, false)?;
        Ok(CommitStats {
            ops: txn.len(),
            elements_added,
            elements_removed,
            wire_bytes,
            retries,
        })
    }

    fn apply_transaction_at_genid(
        &self,
        txn: &NftTransaction,
        genid: u32,
    ) -> Result<CommitStats, NftError> {
        if txn.is_empty() {
            return Ok(CommitStats::default());
        }
        // `nfnetlink` skips the generation check for `NFNL_BATCH_GENID == 0`
        // (`nf_tables` never uses 0 as a live generation): refuse to send an
        // unpinned batch.
        if genid == 0 {
            return Err(NftError::new(
                NftErrorKind::Protocol,
                "NetlinkNftBackend::apply_transaction_at_genid",
                "ruleset generation 0 cannot pin a batch",
            ));
        }
        let (elements_added, elements_removed) = txn.element_counts();
        let sock = self.sock.lock().unwrap_or_else(PoisonError::into_inner);
        let wire_bytes =
            Self::commit_once_locked(&sock, txn, Some(genid), self.max_datagram_bytes, false)?;
        Ok(CommitStats {
            ops: txn.len(),
            elements_added,
            elements_removed,
            wire_bytes,
            retries: 0,
        })
    }

    fn get_genid(&self) -> Result<u32, NftError> {
        let sock = self.sock.lock().unwrap_or_else(PoisonError::into_inner);
        Self::get_genid_locked(&sock)
    }

    fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
        let sock = self.sock.lock().unwrap_or_else(PoisonError::into_inner);
        self.list_table_objects_locked(&sock, table)
    }

    fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
        let sock = self.sock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut retries = 0usize;
        loop {
            match Self::dump_table_owner_locked(&sock, table) {
                Err(err)
                    if err.kind()
                        == NftErrorKind::Kernel {
                            errno: ERRNO_EAGAIN,
                        }
                        && retries < self.max_genid_retries =>
                {
                    retries += 1;
                }
                other => return other,
            }
        }
    }

    fn max_datagram_bytes(&self) -> usize {
        self.max_datagram_bytes
    }

    fn default_conntrack_cleaner(&self) -> Result<Option<Box<dyn ConntrackCleaner>>, NftError> {
        Ok(Some(Box::new(NetlinkConntrackCleaner::open()?)))
    }
}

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
}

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
            }),
        }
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
            let mut staged = guard.state.clone();
            apply_ops_to_fake_state(&mut staged, &txn.ops)?;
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
        let Some(tbl) = guard.state.tables.get(&(NFPROTO_INET, table.to_owned())) else {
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

    fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(Some(err)) = guard.probe_errors.pop_front() {
            return Err(err);
        }
        let probe = guard
            .state
            .tables
            .get(&(NFPROTO_INET, table.to_owned()))
            .map_or(TableOwnerProbe::Absent, |t| TableOwnerProbe::Present {
                userdata: t.userdata.clone(),
            });
        if let Some(Some((name, userdata))) = guard.after_probe_reseed.pop_front() {
            guard.state.tables.insert(
                (NFPROTO_INET, name),
                FakeTableState {
                    family: NFPROTO_INET,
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

fn apply_ops_to_fake_state(state: &mut FakeNftState, ops: &[NftOp]) -> Result<(), NftError> {
    for op in ops {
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
                s.elements.insert(elem.key.clone(), elem.data.clone());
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
                if s.elements.remove(key).is_none() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ERRNO_EINVAL;
    use crate::transaction::split_transaction_into_batches;
    use crate::wire::{
        NFPROTO_INET, NFT_MSG_NEWCHAIN, NFT_MSG_NEWSET, NFT_MSG_NEWTABLE, NFTA_TABLE_USERDATA,
        NLMSG_DONE, NLMSG_ERROR, NLMSG_HDRLEN, SetElem, finalize_nlmsg_at, nft_msg_type,
        push_nfgenmsg, push_nla, push_nla_str, push_nlmsghdr,
    };
    use rustix::net::SocketFlags;

    #[test]
    fn netlink_backend_sends_complete_batch_begin_to_end_per_datagram_and_rejects_oversized() {
        let (client_fd, server_fd) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("unix seqpacket socketpair");
        let max_dgram = 4096usize;
        let backend = NetlinkNftBackend {
            sock: Mutex::new(client_fd),
            use_genid_guard: false,
            max_genid_retries: 0,
            max_datagram_bytes: max_dgram,
        };

        // Build a transaction whose total encoded wire size exceeds `max_dgram` (4 KiB).
        let mut txn = NftTransaction::new();
        txn.push(NftOp::AddTable {
            family: NFPROTO_INET,
            name: "t_test".to_owned(),
        });
        let mut elems = Vec::with_capacity(400);
        for i in 0u32..400 {
            elems.push(SetElem {
                key: i.to_ne_bytes().to_vec(),
                data: SetElemData::Value(vec![
                    10,
                    244,
                    1,
                    u8::try_from(i & 0xff).unwrap_or(0),
                    0x1f,
                    0x90,
                    0,
                    0,
                ]),
            });
        }
        txn.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: "t_test".to_owned(),
            set: "ep_big".to_owned(),
            elems,
        });

        // Passing an oversized atomic NftTransaction directly MUST fail closed with InvalidInput
        // WITHOUT repacking/splitting or sending anything on the socket!
        let oversized_err = backend
            .apply_transaction(&txn)
            .expect_err("oversized single batch must be rejected, never silently split");
        assert_eq!(oversized_err.kind(), NftErrorKind::InvalidInput);
        assert!(oversized_err.is_permanent());

        // Pre-packing via `split_transaction_into_batches` yields >= 3 complete batches,
        // and each pre-packed batch commits cleanly as ONE `BATCH_BEGIN..END` datagram.
        let prepacked = split_transaction_into_batches(&txn, max_dgram).expect("pre-pack");
        assert!(prepacked.len() >= 3);

        let server_thread = std::thread::spawn(move || {
            let mut datagram_count = 0usize;
            let mut buf = vec![0u8; 16_384];
            sockopt::set_socket_timeout(&server_fd, Timeout::Recv, Some(Duration::from_secs(2)))
                .expect("set recv timeout");
            while let Ok((n, _)) = rustix::net::recv(&server_fd, &mut buf, RecvFlags::empty()) {
                if n == 0 {
                    break;
                }
                let dgram = buf.get(..n).unwrap_or(&[]);
                assert!(
                    dgram.len() <= max_dgram,
                    "datagram {} exceeded max_dgram {max_dgram}",
                    dgram.len()
                );
                let headers = decode_batch_headers(dgram).expect("valid nlmsghdr framing");
                assert!(
                    headers.len() >= 3,
                    "expected BEGIN + ops + END, got {} frames",
                    headers.len()
                );
                assert_eq!(
                    headers.first().map(|h| h.msg_type),
                    Some(NFNL_MSG_BATCH_BEGIN),
                    "every send() datagram MUST start with NFNL_MSG_BATCH_BEGIN"
                );
                let end_hdr = headers.last().expect("end header");
                assert_eq!(
                    end_hdr.msg_type, NFNL_MSG_BATCH_END,
                    "every send() datagram MUST end with NFNL_MSG_BATCH_END"
                );
                datagram_count += 1;

                // Reply with NLMSG_ERROR errno=0 for `end_hdr.seq`.
                let mut ack = Vec::with_capacity(36);
                ack.extend_from_slice(&36u32.to_ne_bytes());
                ack.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
                ack.extend_from_slice(&0u16.to_ne_bytes());
                ack.extend_from_slice(&end_hdr.seq.to_ne_bytes());
                ack.extend_from_slice(&0u32.to_ne_bytes());
                ack.extend_from_slice(&0i32.to_ne_bytes());
                ack.extend_from_slice(&[0u8; 16]);
                rustix::net::send(&server_fd, &ack, SendFlags::empty()).expect("send ack");
            }
            datagram_count
        });

        let mut total_wire = 0usize;
        for batch in &prepacked {
            let stats = backend
                .apply_transaction(batch)
                .expect("pre-packed batch commits cleanly");
            total_wire += stats.wire_bytes;
        }
        drop(backend);
        let sent_datagrams = server_thread.join().expect("server thread");
        assert_eq!(sent_datagrams, prepacked.len());
        assert!(total_wire > max_dgram);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn r5_netlink_list_table_objects_dumps_chains_sets_and_handles_enoent() {
        let read_seq = |fd: &OwnedFd| -> u32 {
            let mut buf = [0u8; 256];
            let (n, _) = rustix::net::recv(fd, &mut buf, RecvFlags::empty()).expect("recv req");
            assert!(n >= NLMSG_HDRLEN);
            let b: [u8; 4] = buf.get(8..12).and_then(|s| s.try_into().ok()).expect("seq");
            u32::from_ne_bytes(b)
        };
        let build_done = |seq: u32| -> Vec<u8> {
            let mut buf = Vec::with_capacity(20);
            let start = push_nlmsghdr(&mut buf, NLMSG_DONE, 0, seq);
            buf.extend_from_slice(&0i32.to_ne_bytes());
            finalize_nlmsg_at(&mut buf, start).expect("done");
            buf
        };
        let build_err = |seq: u32, errno: i32| -> Vec<u8> {
            let mut buf = Vec::with_capacity(36);
            let start = push_nlmsghdr(&mut buf, NLMSG_ERROR, 0, seq);
            buf.extend_from_slice(&errno.to_ne_bytes());
            buf.extend_from_slice(&[0u8; 16]);
            finalize_nlmsg_at(&mut buf, start).expect("err");
            buf
        };

        // 1. Populated table dump returns separated base_chains, regular_chains, and sets.
        {
            let (client_fd, server_fd) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let backend = NetlinkNftBackend {
                sock: Mutex::new(client_fd),
                use_genid_guard: false,
                max_genid_retries: 1,
                max_datagram_bytes: DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
            };
            let t = std::thread::spawn(move || {
                // Reply to NFT_MSG_GETCHAIN.
                let seq_ch = read_seq(&server_fd);
                let mut ch_reply = Vec::new();
                // Base chain `prerouting` (with NFTA_CHAIN_HOOK = 4).
                let s1 = push_nlmsghdr(&mut ch_reply, nft_msg_type(NFT_MSG_NEWCHAIN), 0, seq_ch);
                push_nfgenmsg(&mut ch_reply, NFPROTO_INET, 0);
                push_nla_str(&mut ch_reply, 1, "rustkube_proxy").expect("tbl");
                push_nla_str(&mut ch_reply, 3, "prerouting").expect("name");
                push_nla(&mut ch_reply, 4, &[0u8; 4]).expect("hook");
                finalize_nlmsg_at(&mut ch_reply, s1).expect("fin1");
                // Regular chain `disp_nat_g0`.
                let s2 = push_nlmsghdr(&mut ch_reply, nft_msg_type(NFT_MSG_NEWCHAIN), 0, seq_ch);
                push_nfgenmsg(&mut ch_reply, NFPROTO_INET, 0);
                push_nla_str(&mut ch_reply, 1, "rustkube_proxy").expect("tbl");
                push_nla_str(&mut ch_reply, 3, "disp_nat_g0").expect("name");
                finalize_nlmsg_at(&mut ch_reply, s2).expect("fin2");
                ch_reply.extend_from_slice(&build_done(seq_ch));
                rustix::net::send(&server_fd, &ch_reply, SendFlags::empty()).expect("send chains");

                // Reply to NFT_MSG_GETSET.
                let seq_set = read_seq(&server_fd);
                let mut set_reply = Vec::new();
                let s3 = push_nlmsghdr(&mut set_reply, nft_msg_type(NFT_MSG_NEWSET), 0, seq_set);
                push_nfgenmsg(&mut set_reply, NFPROTO_INET, 0);
                push_nla_str(&mut set_reply, 1, "rustkube_proxy").expect("tbl");
                push_nla_str(&mut set_reply, 2, "svc_vmap_v4").expect("name");
                finalize_nlmsg_at(&mut set_reply, s3).expect("fin3");
                set_reply.extend_from_slice(&build_done(seq_set));
                rustix::net::send(&server_fd, &set_reply, SendFlags::empty()).expect("send sets");
            });
            let inv = backend
                .list_table_objects("rustkube_proxy")
                .expect("list_table_objects");
            t.join().expect("server");
            assert_eq!(inv.base_chains, vec!["prerouting".to_owned()]);
            assert_eq!(inv.regular_chains, vec!["disp_nat_g0".to_owned()]);
            assert_eq!(inv.sets, vec!["svc_vmap_v4".to_owned()]);
        }

        // 2. Non-existent table (`ENOENT`) returns empty TableInventory cleanly!
        {
            let (client_fd, server_fd) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let backend = NetlinkNftBackend {
                sock: Mutex::new(client_fd),
                use_genid_guard: false,
                max_genid_retries: 1,
                max_datagram_bytes: DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
            };
            let t = std::thread::spawn(move || {
                let seq_ch = read_seq(&server_fd);
                let reply = build_err(seq_ch, -ERRNO_ENOENT);
                rustix::net::send(&server_fd, &reply, SendFlags::empty()).expect("send enoent");
                let seq_set = read_seq(&server_fd);
                let reply2 = build_err(seq_set, -ERRNO_ENOENT);
                rustix::net::send(&server_fd, &reply2, SendFlags::empty()).expect("send enoent2");
            });
            let inv = backend
                .list_table_objects("rustkube_proxy")
                .expect("ENOENT yields empty inventory");
            t.join().expect("server");
            assert!(inv.is_empty());
        }

        // 3. `NFT_MSG_GETGEN` returning `-EINVAL` maps to `NftErrorKind::Unsupported` (`is_permanent() == true`).
        {
            let (client_fd, server_fd) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let backend = NetlinkNftBackend {
                sock: Mutex::new(client_fd),
                use_genid_guard: true,
                max_genid_retries: 1,
                max_datagram_bytes: DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
            };
            let t = std::thread::spawn(move || {
                let seq = read_seq(&server_fd);
                let reply = build_err(seq, -ERRNO_EINVAL);
                rustix::net::send(&server_fd, &reply, SendFlags::empty()).expect("send einval");
            });
            let err = backend
                .get_genid()
                .expect_err("EINVAL on NFT_MSG_GETGEN must fail as Unsupported");
            t.join().expect("server");
            assert_eq!(err.kind(), NftErrorKind::Unsupported);
            assert!(err.is_permanent());
        }
    }

    /// R7 P1-1: the PRODUCTION `NetlinkNftBackend::probe_table_owner`
    /// (real `GETTABLE` send + recv + dump parsing over a socket) reports
    /// `Absent` only after a complete dump lacking the table, and turns a
    /// kernel `ENOENT` reply into `Err` — never `Absent`.
    #[test]
    fn r7_p1_1_netlink_gettable_enoent_is_error_and_absent_needs_complete_dump() {
        fn read_seq(fd: &OwnedFd) -> u32 {
            let mut buf = [0u8; 256];
            let (n, _) = rustix::net::recv(fd, &mut buf, RecvFlags::empty()).expect("recv req");
            assert!(n >= NLMSG_HDRLEN);
            let b: [u8; 4] = buf.get(8..12).and_then(|s| s.try_into().ok()).expect("seq");
            u32::from_ne_bytes(b)
        }
        fn backend_pair() -> (NetlinkNftBackend, OwnedFd) {
            let (client_fd, server_fd) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let backend = NetlinkNftBackend {
                sock: Mutex::new(client_fd),
                use_genid_guard: false,
                max_genid_retries: 1,
                max_datagram_bytes: DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
            };
            (backend, server_fd)
        }

        // 1. `ENOENT` from the GETTABLE dump is an error, not `Absent`.
        let (backend, server_fd) = backend_pair();
        let t = std::thread::spawn(move || {
            let seq = read_seq(&server_fd);
            let mut reply = Vec::with_capacity(36);
            let start = push_nlmsghdr(&mut reply, NLMSG_ERROR, 0, seq);
            reply.extend_from_slice(&(-ERRNO_ENOENT).to_ne_bytes());
            reply.extend_from_slice(&[0u8; 16]);
            finalize_nlmsg_at(&mut reply, start).expect("err");
            rustix::net::send(&server_fd, &reply, SendFlags::empty()).expect("send enoent");
        });
        let res = backend.probe_table_owner("rustkube_proxy");
        t.join().expect("server");
        let err = res.expect_err("ENOENT from GETTABLE must be Err, never Absent");
        assert_eq!(
            err.kind(),
            NftErrorKind::Kernel {
                errno: ERRNO_ENOENT
            }
        );

        // 2. A complete dump (other tables + `NLMSG_DONE`) lacking the
        //    table is the only way to get `Absent`; a listed table is
        //    `Present` with its marker.
        for (listed, expect) in [
            ("other_table", TableOwnerProbe::Absent),
            (
                "rustkube_proxy",
                TableOwnerProbe::Present {
                    userdata: Some(b"mk".to_vec()),
                },
            ),
        ] {
            let (backend, server_fd) = backend_pair();
            let t = std::thread::spawn(move || {
                let seq = read_seq(&server_fd);
                let mut reply = Vec::new();
                let s1 = push_nlmsghdr(&mut reply, nft_msg_type(NFT_MSG_NEWTABLE), 0, seq);
                push_nfgenmsg(&mut reply, NFPROTO_INET, 0);
                push_nla_str(&mut reply, 1, listed).expect("name");
                push_nla(&mut reply, NFTA_TABLE_USERDATA, b"mk").expect("udata");
                finalize_nlmsg_at(&mut reply, s1).expect("fin");
                let s2 = push_nlmsghdr(&mut reply, NLMSG_DONE, 0, seq);
                reply.extend_from_slice(&0i32.to_ne_bytes());
                finalize_nlmsg_at(&mut reply, s2).expect("done");
                rustix::net::send(&server_fd, &reply, SendFlags::empty()).expect("send dump");
            });
            let probe = backend
                .probe_table_owner("rustkube_proxy")
                .expect("complete dump probes cleanly");
            t.join().expect("server");
            assert_eq!(probe, expect);
        }
    }
}
