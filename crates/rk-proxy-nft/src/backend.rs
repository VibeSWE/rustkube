//! [`NftBackend`] trait with [`NetlinkNftBackend`] (Linux `AF_NETLINK`
//! `NETLINK_NETFILTER`) and [`FakeNftBackend`] (deterministic in-memory
//! transactional verifier).

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{self, Timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use crate::conntrack::{ConntrackCleaner, NetlinkConntrackCleaner};
pub use crate::error::CommitStats;
use crate::error::{
    ERRNO_EACCES, ERRNO_EAGAIN, ERRNO_EBUSY, ERRNO_EEXIST, ERRNO_EINVAL, ERRNO_ENOENT,
    ERRNO_EOPNOTSUPP, ERRNO_EPERM, ERRNO_ERESTART, NftError, NftErrorKind,
};
use crate::transaction::{NftOp, NftTransaction};
use crate::wire::{
    BaseChainHook, BatchReplyFilter, ChainInfo, DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
    NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFPROTO_INET, NftExpr, SetElemData, SetSpec,
    TableOwnerProbe, decode_batch_headers, encode_getchain_dump_all_request,
    encode_getchain_dump_request, encode_getgen_request, encode_getset_dump_request,
    encode_getsetelem_dump_request, encode_gettable_dump_request, parse_batch_commit_reply,
    parse_chain_dump_datagram, parse_chain_info_dump_datagram, parse_genid_reply_for_pid,
    parse_set_dump_datagram, parse_setelem_dump_datagram, parse_table_dump_datagram,
    validate_nft_name,
};
use crate::wire::{NLMSG_DONE, NLMSG_ERROR, NLMSG_ERROR_MIN_PAYLOAD, NLMSG_HDRLEN, align4};

/// Default `SO_RCVTIMEO` bound applied to `NETLINK_NETFILTER` sockets.
pub const NFNETLINK_RECV_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of generation-ID conflict retries before returning the error.
pub const DEFAULT_MAX_GENID_RETRIES: usize = 3;

/// Upper bound on non-blocking drain reads after an unclean batch-commit exit.
///
/// Far above what a `2 MiB` (`4 MiB` effective) `SO_RCVBUF` can hold (every queued
/// netlink `skb` costs `>= 256 B` of truesize), so the drain always reaches `EAGAIN`.
/// Exhausting it (like any hard drain failure) retires the socket.
const MAX_ABORT_DRAIN_READS: usize = 1 << 16;

/// Bounded scratch buffer that dequeues (and lets the kernel truncate) one
/// over-cap datagram; only its `nlmsghdr` is ever copied out.
const OVERSIZED_DISCARD_BYTES: usize = 64;

/// Initial receive buffer for batch-commit replies (`64 KiB`).
///
/// Without `NETLINK_CAP_ACK`, Linux echoes the WHOLE failed request after the
/// `nlmsgerr` header, and one encoded `NFT_MSG_NEWSETELEM` may carry up to
/// [`crate::wire::MAX_SET_ELEM_LIST_BYTES`] (`32 KiB`) of element payload plus
/// headers. Larger replies are still received whole: see
/// [`NetlinkNftBackend::recv_whole_datagram`].
const BATCH_REPLY_RECV_BUF_BYTES: usize = 64 * 1024;
const _: () = assert!(BATCH_REPLY_RECV_BUF_BYTES >= 2 * crate::wire::MAX_SET_ELEM_LIST_BYTES);

/// Hard cap on one netlink reply datagram grown via `MSG_PEEK | MSG_TRUNC`.
///
/// A larger datagram is dequeued and discarded (never left at the head of the
/// queue, never buffered whole) and reported as `EMSGSIZE`.
const MAX_REPLY_DATAGRAM_BYTES: usize = 16 * 1024 * 1024;

/// Initial receive buffer for `NLM_F_DUMP` replies (`32 KiB`, the largest
/// dump `skb` Linux builds); larger datagrams are still received whole.
const DUMP_RECV_BUF_BYTES: usize = 32 * 1024;

/// Context of the trailing `NFT_MSG_GETGEN` commit-fence `send()`.
const FENCE_SEND_CTX: &str = "NFT_MSG_GETGEN batch fence send";

/// Context of the batch-commit reply `recv()`.
const BATCH_RECV_CTX: &str = "nft batch recv";

/// Maximum consecutive `EINTR` retries on a single netlink `send()` call.
const MAX_SEND_EINTR_RETRIES: usize = 16;

/// Test-only, per-thread netlink syscall fault injection: lets regressions
/// fail a specific `send()` / `recv()` (`EACCES`, `ENOBUFS`, ...) at an exact
/// point of a real socket exchange without touching any other test thread.
#[cfg(test)]
pub(crate) mod io_fault {
    use std::cell::{Cell, RefCell};

    use rustix::fd::OwnedFd;

    use super::NetnsId;

    /// Netlink syscall site, tagged with its operation context.
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub(crate) enum IoSite<'a> {
        /// A `send()` (context such as `"NFT_MSG_GETGEN batch fence send"`).
        Send(&'a str),
        /// A blocking reply `recv()` (`"nft batch recv"`, `"NFT_MSG_GETCHAIN recv"`, ...).
        Recv(&'a str),
        /// One non-blocking receive-queue drain `recv()`.
        Drain,
    }

    type Hook = Box<dyn FnMut(IoSite<'_>) -> Option<rustix::io::Errno>>;
    type ReopenHook = Box<dyn FnMut() -> Option<(OwnedFd, Option<u32>)>>;
    type NetnsHook = Box<dyn FnMut() -> Option<NetnsId>>;
    type CtSocketHook = Box<dyn FnMut() -> Option<OwnedFd>>;
    type GetsocknameHook = Box<dyn FnMut() -> Option<rustix::io::Result<u32>>>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static REOPEN: RefCell<Option<ReopenHook>> = const { RefCell::new(None) };
        static NETNS: RefCell<Option<NetnsHook>> = const { RefCell::new(None) };
        static NETNS_PATH: RefCell<Option<String>> = const { RefCell::new(None) };
        static CT_SOCKET: RefCell<Option<CtSocketHook>> = const { RefCell::new(None) };
        static GETSOCKNAME: RefCell<Option<GetsocknameHook>> = const { RefCell::new(None) };
        static ROUTE_SOCKET: RefCell<Option<CtSocketHook>> = const { RefCell::new(None) };
        static REPLY_CAP: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Installs `hook` for the current thread; `Some(errno)` fails that
    /// syscall (without performing it), `None` lets it run.
    pub(crate) fn install(hook: impl FnMut(IoSite<'_>) -> Option<rustix::io::Errno> + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Installs the current thread's replacement for reopening a retired
    /// socket: `Some((fd, port))` is the fresh socket, `None` fails the
    /// reopen. `port` is the simulated `getsockname` port ID (`None` = the
    /// call failed) and is verified like a live one (R6 P1-1: `None` or `0`
    /// fails the reopen closed). Without a hook, test builds never open a
    /// live netlink socket: the reopen fails.
    pub(crate) fn install_reopen(hook: impl FnMut() -> Option<(OwnedFd, Option<u32>)> + 'static) {
        REOPEN.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// R4 P1-3: overrides the current thread's network-namespace identity
    /// (`/proc/thread-self/ns/net`) for the current thread: `Some(id)` is the
    /// reported namespace, `None` makes it unreadable. Without a hook the
    /// real `/proc` identity is read.
    pub(crate) fn install_netns(hook: impl FnMut() -> Option<NetnsId> + 'static) {
        NETNS.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// R5 P1-1: replaces the `/proc/thread-self/ns/net` path the current
    /// thread reads (e.g. with a nonexistent path, to prove an unreadable
    /// thread identity fails closed instead of falling back elsewhere).
    pub(crate) fn set_netns_path(path: Option<String>) {
        NETNS_PATH.with(|p| *p.borrow_mut() = path);
    }

    /// R5 P1-1: supplies the default conntrack cleaner's socket for the
    /// current thread (`None` from the hook fails its creation). Without a
    /// hook a real `NETLINK_NETFILTER` socket is opened.
    pub(crate) fn install_ct_socket(hook: impl FnMut() -> Option<OwnedFd> + 'static) {
        CT_SOCKET.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// R6 P1-1: replaces the result of the `getsockname` call that verifies a
    /// freshly bound `NETLINK_NETFILTER` socket's port ID on the current
    /// thread: `Some(Ok(port))` / `Some(Err(errno))` is reported instead of
    /// the real call, `None` lets it run.
    pub(crate) fn install_getsockname(
        hook: impl FnMut() -> Option<rustix::io::Result<u32>> + 'static,
    ) {
        GETSOCKNAME.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// R6 P1-2: supplies the `NETLINK_ROUTE` discovery socket the backend's
    /// [`super::NftBackend::route_socket_opener`] creates on the current
    /// thread (`None` from the hook fails its creation). Without a hook a
    /// real `NETLINK_ROUTE` socket is opened.
    pub(crate) fn install_route_socket(hook: impl FnMut() -> Option<OwnedFd> + 'static) {
        ROUTE_SOCKET.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Overrides the per-datagram reply cap (`MAX_REPLY_DATAGRAM_BYTES`) for
    /// the current thread, so over-cap datagrams fit a test socketpair.
    pub(crate) fn set_reply_cap(cap: Option<usize>) {
        REPLY_CAP.with(|c| c.set(cap));
    }

    /// Removes the current thread's hooks and reply-cap override.
    pub(crate) fn clear() {
        HOOK.with(|h| *h.borrow_mut() = None);
        REOPEN.with(|h| *h.borrow_mut() = None);
        NETNS.with(|h| *h.borrow_mut() = None);
        NETNS_PATH.with(|p| *p.borrow_mut() = None);
        CT_SOCKET.with(|h| *h.borrow_mut() = None);
        GETSOCKNAME.with(|h| *h.borrow_mut() = None);
        ROUTE_SOCKET.with(|h| *h.borrow_mut() = None);
        REPLY_CAP.with(|c| c.set(None));
    }

    pub(super) fn check(site: IoSite<'_>) -> Option<rustix::io::Errno> {
        HOOK.with(|h| h.borrow_mut().as_mut().and_then(|hook| hook.as_mut()(site)))
    }

    pub(super) fn reopen() -> Option<(OwnedFd, Option<u32>)> {
        REOPEN.with(|h| h.borrow_mut().as_mut().and_then(|hook| hook.as_mut()()))
    }

    /// `Some(hooked identity)` when a netns hook is installed, else `None`.
    pub(super) fn netns() -> Option<Option<NetnsId>> {
        NETNS.with(|h| h.borrow_mut().as_mut().map(|hook| hook.as_mut()()))
    }

    pub(super) fn netns_path() -> Option<String> {
        NETNS_PATH.with(|p| p.borrow().clone())
    }

    /// `Some(hook result)` when a conntrack-socket hook is installed.
    pub(super) fn ct_socket() -> Option<Option<OwnedFd>> {
        CT_SOCKET.with(|h| h.borrow_mut().as_mut().map(|hook| hook.as_mut()()))
    }

    /// `Some(hook result)` when a `getsockname` hook is installed and
    /// overrides this call.
    pub(super) fn getsockname() -> Option<rustix::io::Result<u32>> {
        GETSOCKNAME.with(|h| h.borrow_mut().as_mut().and_then(|hook| hook.as_mut()()))
    }

    /// `Some(hook result)` when a route-socket hook is installed.
    pub(super) fn route_socket() -> Option<Option<OwnedFd>> {
        ROUTE_SOCKET.with(|h| h.borrow_mut().as_mut().map(|hook| hook.as_mut()()))
    }

    pub(super) fn reply_cap() -> Option<usize> {
        REPLY_CAP.with(Cell::get)
    }
}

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

    /// RC16FC-07-R4-5: the raw key bytes of every element of set/map `set`
    /// in `inet <table>` (`NFT_MSG_GETSETELEM`). The default (a backend that
    /// cannot list elements) fails with [`NftErrorKind::Unsupported`].
    fn list_set_keys(&self, table: &str, set: &str) -> Result<Vec<Vec<u8>>, NftError> {
        let _ = (table, set);
        Err(NftError::new(
            NftErrorKind::Unsupported,
            "list_set_keys",
            "backend cannot list set elements",
        ))
    }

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

    /// R6 P1-2: creator of the raw `NETLINK_ROUTE` sockets that the
    /// applier's DEFAULT local route ([`crate::discover_local_route_table`])
    /// and address ([`crate::discover_local_node_port_addrs`]) discovery use
    /// to scope UDP conntrack eviction.
    ///
    /// A backend bound to a network namespace MUST return a creator that
    /// only yields sockets in THAT namespace (or fails, in which case the
    /// discovery — and every eviction depending on it — fails closed).
    /// [`NetlinkNftBackend`] brackets each `socket()` with its pinned
    /// namespace checks. `None` (the default, e.g. [`FakeNftBackend`]) means
    /// the backend has no kernel namespace: the calling thread's is used.
    fn route_socket_opener(&self) -> Option<RouteSocketOpener> {
        None
    }
}

/// R6 P1-2: creates one raw (unbound) `NETLINK_ROUTE` socket in a backend's
/// network namespace (see [`NftBackend::route_socket_opener`]).
pub type RouteSocketOpener = Arc<dyn Fn() -> Result<OwnedFd, NftError> + Send + Sync>;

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

    fn list_set_keys(&self, table: &str, set: &str) -> Result<Vec<Vec<u8>>, NftError> {
        (**self).list_set_keys(table, set)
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

    fn route_socket_opener(&self) -> Option<RouteSocketOpener> {
        (**self).route_socket_opener()
    }
}

/// Preferred socket send/receive buffer size (`2 MiB`) requested on `NETLINK_NETFILTER`.
const PREFERRED_NETLINK_BUF_BYTES: usize = 2 * 1024 * 1024;

/// R5 P1-1: the ONLY source of a thread's network-namespace identity.
///
/// `/proc/self/ns/net` is deliberately never consulted: it names the
/// thread-group LEADER's namespace, which differs from the calling thread's
/// after a `setns(CLONE_NEWNET)` on a worker thread. Without
/// `/proc/thread-self` the identity is unreadable and every check fails closed.
const THREAD_NETNS_PATH: &str = "/proc/thread-self/ns/net";

/// R4 P1-3: identity `(st_dev, st_ino)` of a network namespace, read from
/// the calling thread's `/proc/thread-self/ns/net` (R5 P1-1: no fallback).
///
/// `socket()` binds a netlink socket to the CALLING THREAD's namespace, so
/// [`NetlinkNftBackend`] pins its namespace at [`NetlinkNftBackend::open`]
/// ([`NetnsPin`]) and refuses any socket created while the creating thread is
/// in another one.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct NetnsId {
    dev: u64,
    ino: u64,
}

impl NetnsId {
    const CTX: &'static str = "NetlinkNftBackend: network namespace identity";

    /// Reads the calling thread's network-namespace identity; fails closed
    /// (never guesses, never falls back to `/proc/self`) when
    /// `/proc/thread-self/ns/net` is unreadable.
    fn current() -> Result<Self, NftError> {
        #[cfg(test)]
        if let Some(hooked) = io_fault::netns() {
            return hooked.ok_or_else(|| {
                NftError::new(
                    NftErrorKind::Io,
                    Self::CTX,
                    "test build: network namespace identity unavailable",
                )
            });
        }
        let path = Self::thread_netns_path();
        std::fs::metadata(&path)
            .map(|md| Self::from_metadata(&md))
            .map_err(|err| Self::unreadable(&path, &err))
    }

    /// [`THREAD_NETNS_PATH`] (test builds may override it per thread).
    fn thread_netns_path() -> String {
        #[cfg(test)]
        if let Some(path) = io_fault::netns_path() {
            return path;
        }
        THREAD_NETNS_PATH.to_owned()
    }

    fn from_metadata(md: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: md.dev(),
            ino: md.ino(),
        }
    }

    #[cold]
    #[inline(never)]
    fn unreadable(path: &str, err: &std::io::Error) -> NftError {
        NftError::new(
            NftErrorKind::Io,
            Self::CTX,
            format!(
                "cannot read the calling thread's network namespace identity from {path}: {err} \
                 (failing closed; the thread-group leader's namespace is never substituted)"
            ),
        )
    }
}

/// R5 P1-2: a LIVE kernel reference to the network namespace a
/// [`NetlinkNftBackend`] was opened in, held for the backend's whole lifetime.
///
/// A bare `(st_dev, st_ino)` is not a stable identity: once every socket in
/// the original namespace is closed (e.g. after retirement) the namespace
/// can be destroyed and its `nsfs` inode number reused by a NEW namespace.
/// Holding an open descriptor on `/proc/thread-self/ns/net` keeps the
/// original namespace alive, so its `(st_dev, st_ino)` — read from the
/// pinned descriptor itself (`fstat`) — cannot be reassigned while the
/// backend exists. (`rustix` exposes no safe `SO_NETNS_COOKIE` getter and
/// this crate is `#![forbid(unsafe_code)]`.)
#[derive(Debug)]
pub(crate) struct NetnsPin {
    /// Owned descriptor on the namespace's `nsfs` inode (never read; held
    /// only to pin the namespace).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "held only so its open descriptor keeps the namespace alive"
        )
    )]
    handle: std::fs::File,
    /// `fstat(handle)` identity taken when pinned.
    id: NetnsId,
}

impl NetnsPin {
    /// Pins the calling thread's network namespace (fails closed when
    /// `/proc/thread-self/ns/net` cannot be opened or `fstat`ed).
    fn pin_current() -> Result<Self, NftError> {
        let path = NetnsId::thread_netns_path();
        let handle = std::fs::File::open(&path).map_err(|err| NetnsId::unreadable(&path, &err))?;
        let md = handle
            .metadata()
            .map_err(|err| NetnsId::unreadable(&path, &err))?;
        let id = NetnsId::from_metadata(&md);
        // R5 P1-1: the pinned handle must be the namespace the calling
        // thread is in RIGHT NOW (re-sampled by path after opening).
        let now = NetnsId::current()?;
        if now != id {
            return Err(NftError::new(
                NftErrorKind::Io,
                NetnsId::CTX,
                format!(
                    "calling thread's network namespace {now:?} changed while pinning {id:?}; \
                     refusing to open the backend"
                ),
            ));
        }
        Ok(Self { handle, id })
    }

    /// `fstat` identity of the pinned descriptor (unchanged for the
    /// backend's lifetime because the descriptor keeps the namespace alive).
    #[cfg(test)]
    fn handle_identity(&self) -> std::io::Result<NetnsId> {
        self.handle.metadata().map(|md| NetnsId::from_metadata(&md))
    }

    /// R5 P1-1: fails unless the calling thread is in the pinned namespace
    /// right now (`when` names the sample point; an unreadable identity fails).
    fn verify_current(&self, ctx: &str, when: &str) -> Result<(), NftError> {
        let current = NetnsId::current()
            .map_err(|err| NftError::new(err.kind(), ctx.to_owned(), err.detail().to_owned()))?;
        if current == self.id {
            return Ok(());
        }
        Err(NftError::new(
            NftErrorKind::Io,
            ctx.to_owned(),
            format!(
                "calling thread's network namespace {current:?} ({when}) differs from the pinned \
                 namespace {:?} the backend was opened in; refusing to redirect netfilter \
                 operations",
                self.id
            ),
        ))
    }

    /// R5 P1-1: runs `create` (one `socket()` call) bracketed by two samples
    /// of the calling thread's namespace — immediately BEFORE and immediately
    /// AFTER — both of which must equal the pinned namespace. A socket created
    /// across a namespace switch is dropped (closed) before it is returned,
    /// so no request is ever sent on it.
    fn create_bracketed<T>(
        &self,
        ctx: &str,
        create: impl FnOnce() -> Result<T, NftError>,
    ) -> Result<T, NftError> {
        self.verify_current(ctx, "before socket creation")?;
        let created = create()?;
        // `created` is dropped (closed, unused) on mismatch.
        self.verify_current(ctx, "after socket creation")?;
        Ok(created)
    }
}

/// R4 P1-2: whether `dgram` carries the terminator of the dump
/// `(local_pid, seq)` — its `NLMSG_DONE`, or an `NLMSG_ERROR` whose errno
/// proves the dump never started ([`dump_error_ends_dump`]). Scans every
/// frame of the datagram and stops at the first malformed one (nothing after
/// it can be trusted).
///
/// R6 P1-1: `local_pid` is the live socket's verified, non-zero port ID — a
/// frame from any other port never terminates the dump.
///
/// R6 P2: an `NLMSG_ERROR` counts only when it carries the FULL `nlmsgerr`
/// prefix ([`NLMSG_ERROR_MIN_PAYLOAD`] = `errno` + echoed `nlmsghdr`, i.e.
/// `nlmsg_len >= 16 + 20`), exactly the length the wire parser requires; a
/// truncated one is malformed, so it can never authorize socket reuse.
fn dump_terminator_seen(dgram: &[u8], seq: u32, local_pid: u32) -> bool {
    let mut offset = 0usize;
    while let Some(rest) = dgram.get(offset..) {
        let Some(&[l0, l1, l2, l3, t0, t1, _, _, s0, s1, s2, s3, p0, p1, p2, p3]) =
            rest.first_chunk::<NLMSG_HDRLEN>()
        else {
            return false;
        };
        let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if nl_len < NLMSG_HDRLEN || nl_len > rest.len() {
            return false;
        }
        let msg_type = u16::from_ne_bytes([t0, t1]);
        let msg_seq = u32::from_ne_bytes([s0, s1, s2, s3]);
        let msg_pid = u32::from_ne_bytes([p0, p1, p2, p3]);
        if msg_seq == seq && msg_pid == local_pid {
            if msg_type == NLMSG_DONE {
                return true;
            }
            if msg_type == NLMSG_ERROR {
                // R6 P2: a truncated `nlmsgerr` is malformed: stop scanning.
                let Some(&[e0, e1, e2, e3, ..]) = rest
                    .get(NLMSG_HDRLEN..nl_len)
                    .and_then(<[u8]>::first_chunk::<NLMSG_ERROR_MIN_PAYLOAD>)
                else {
                    return false;
                };
                if dump_error_ends_dump(i32::from_ne_bytes([e0, e1, e2, e3])) {
                    return true;
                }
            }
        }
        offset = offset.saturating_add(align4(nl_len));
    }
    false
}

/// R5 P1-3: whether a correlated dump `NLMSG_ERROR(errno)` proves that NO
/// kernel dump is left running for the socket.
///
/// Linux `__netlink_dump_start()` sets `cb_running` BEFORE the first
/// `netlink_dump()`, which can fail with `-ENOBUFS` (receive buffer full, skb
/// allocation failure) while leaving `cb_running` set; that error still
/// reaches user space as an `NLMSG_ERROR`, and a later dump on the same socket
/// then fails with `EBUSY`. Only errnos returned before dump startup (request
/// validation, permission, lookup) are accepted as terminators; every other
/// errno (`ENOBUFS`, `EAGAIN`, `EINTR`, `ENOMEM`, `EBUSY`, unknown ...) requires
/// the dump's correlated `NLMSG_DONE`, or the socket is retired.
const fn dump_error_ends_dump(errno: i32) -> bool {
    matches!(
        errno.saturating_neg(),
        ERRNO_ENOENT | ERRNO_EINVAL | ERRNO_EPERM | ERRNO_EACCES | ERRNO_EOPNOTSUPP
    )
}

/// Real Linux `AF_NETLINK` `NETLINK_NETFILTER` transactional `nf_tables` backend.
///
/// Uses pure-Rust netlink framing via `rustix` (zero `unsafe`, zero `libnftnl`,
/// zero `nft` subprocesses) with complete single-datagram `NFNL_MSG_BATCH_BEGIN..END`
/// commits (NEVER splitting a single batch across multiple `send()` calls, because Linux
/// `net/netfilter/nfnetlink.c` processes each datagram independently!), trailing
/// `NFT_MSG_GETGEN` commit-fence confirmation (uniform across Linux `< 6.10` and
/// `>= 6.10`), strict `nlmsg_seq`/`nlmsg_pid` correlation, ambiguous post-`send`
/// commit detection, and optimistic generation-ID conflict retry.
///
/// R3 P1: a socket whose receive queue cannot be proven empty after an error
/// (hard drain `recv` error, EOF, or [`MAX_ABORT_DRAIN_READS`] exhausted) is
/// retired — closed, never reused — and the next call reopens a fresh one.
///
/// R4 P1-3 / R5 P1-1 / R5 P1-2: the namespace [`Self::open`] ran in is
/// pinned for the backend's lifetime ([`NetnsPin`]); every socket (initial,
/// replacement, default conntrack cleaner) is kept only when the creating
/// thread is in that namespace both immediately before and immediately after
/// `socket()`; otherwise it is closed unused and the call fails closed.
pub struct NetlinkNftBackend {
    /// `None` once the socket was retired (reopened lazily by the next call).
    sock: Mutex<Option<NlSock>>,
    use_genid_guard: bool,
    max_genid_retries: usize,
    /// R4 P2: effective per-datagram send limit of the CURRENT socket
    /// (derived from its `SO_SNDBUF`); re-derived under the `sock` mutex
    /// whenever a replacement socket is opened.
    max_datagram_bytes: AtomicUsize,
    /// R4 P1-3 / R5 P1-2: live, pinned reference to the network namespace
    /// the original socket was opened in (R6 P1-2: shared with the
    /// [`NftBackend::route_socket_opener`] creators handed out).
    netns: Arc<NetnsPin>,
}

/// One bound `NETLINK_NETFILTER` socket plus its per-use retirement mark.
struct NlSock {
    fd: OwnedFd,
    /// R6 P1-1: kernel-assigned port ID (`nlmsg_pid` every accepted reply
    /// must carry), verified non-zero via `getsockname` before the socket was
    /// ever used ([`NetlinkNftBackend::verified_port_id`]). Never optional:
    /// no live socket can skip port-ID filtering.
    local_pid: NonZeroU32,
    /// Set (only under the backend mutex) when the receive queue could not
    /// be verified empty; [`NetlinkNftBackend::with_sock`] then closes it.
    retired: Cell<bool>,
}

impl NlSock {
    const fn new(fd: OwnedFd, local_pid: NonZeroU32) -> Self {
        Self {
            fd,
            local_pid,
            retired: Cell::new(false),
        }
    }

    /// R6 P1-1: the verified port ID as a raw `nlmsg_pid`.
    #[inline]
    const fn port_id(&self) -> u32 {
        self.local_pid.get()
    }

    /// R6 P1-1: the reply filter handed to the wire parsers — ALWAYS
    /// `Some(port ID)`, so every parser filters by port.
    #[inline]
    const fn reply_pid(&self) -> Option<u32> {
        Some(self.port_id())
    }

    #[cold]
    #[inline(never)]
    fn retire(&self) {
        self.retired.set(true);
    }

    #[inline]
    fn is_retired(&self) -> bool {
        self.retired.get()
    }
}

impl AsFd for NlSock {
    #[inline]
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl NetlinkNftBackend {
    /// Opens and binds a `NETLINK_NETFILTER` raw socket in the current netns
    /// with a bounded `SO_RCVTIMEO` timeout and tuned `SO_SNDBUF`/`SO_RCVBUF`.
    ///
    /// `NETLINK_CAP_ACK` is NOT set: `rustix` has no safe `SOL_NETLINK` setter and
    /// this crate is `#![forbid(unsafe_code)]`. Error replies therefore echo the
    /// whole failed request, and every batch-commit reply is received whole via
    /// `MSG_PEEK | MSG_TRUNC` sizing (`recv_whole_datagram`), so an `NLMSG_ERROR`
    /// header is never truncated away regardless of the echoed request size.
    ///
    /// R4 P1-3 / R5 P1-1 / R5 P1-2: the calling thread's network namespace is
    /// pinned by an open descriptor on `/proc/thread-self/ns/net` (failing
    /// closed when it cannot be read; `/proc/self/ns/net` is never used), and
    /// the socket is created between two matching samples of it, so neither
    /// this socket nor a later replacement can silently land in another
    /// namespace.
    pub fn open() -> Result<Self, NftError> {
        let netns = Arc::new(NetnsPin::pin_current()?);
        let (sock, local_pid, max_datagram_bytes) =
            Self::open_socket(&netns, "NetlinkNftBackend::open")?;
        Ok(Self {
            sock: Mutex::new(Some(NlSock::new(sock, local_pid))),
            use_genid_guard: true,
            max_genid_retries: DEFAULT_MAX_GENID_RETRIES,
            max_datagram_bytes: AtomicUsize::new(max_datagram_bytes),
            netns,
        })
    }

    /// Effective per-datagram send limit derived from `sock`'s `SO_SNDBUF`.
    fn send_limit_for(sock: &OwnedFd) -> usize {
        match sockopt::socket_send_buffer_size(sock) {
            Ok(actual) if actual >= 32 * 1024 => {
                (actual / 2).clamp(16 * 1024, DEFAULT_MAX_NETLINK_DATAGRAM_BYTES)
            }
            Ok(actual) => actual.saturating_sub(4096).max(4096),
            Err(_) => DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
        }
    }

    /// Opens, tunes and binds one `NETLINK_NETFILTER` socket in the pinned
    /// namespace (R5 P1-1: `socket()` bracketed by [`NetnsPin`] checks);
    /// returns it with its port ID and the derived `max_datagram_bytes`.
    ///
    /// R6 P1-1: the port ID MUST be verified (`getsockname` succeeds, returns
    /// an `AF_NETLINK` address and a non-zero port); otherwise the socket is
    /// closed (dropped) and the open fails — never returned unfiltered.
    fn open_socket(netns: &NetnsPin, ctx: &str) -> Result<(OwnedFd, NonZeroU32, usize), NftError> {
        let sock = netns.create_bracketed(ctx, || {
            rustix::net::socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                Some(rustix::net::netlink::NETFILTER),
            )
            .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "open NETLINK_NETFILTER"))
        })?;

        sockopt::set_socket_timeout(&sock, Timeout::Recv, Some(NFNETLINK_RECV_TIMEOUT)).map_err(
            |e| NftError::from_os_errno(e, NftErrorKind::Io, "set NETLINK_NETFILTER SO_RCVTIMEO"),
        )?;

        // Best-effort buffer sizing so large multi-datagram batches never hit ENOBUFS/EMSGSIZE.
        let _ = sockopt::set_socket_send_buffer_size(&sock, PREFERRED_NETLINK_BUF_BYTES).ok();
        let _ = sockopt::set_socket_recv_buffer_size(&sock, PREFERRED_NETLINK_BUF_BYTES).ok();

        let max_datagram_bytes = Self::send_limit_for(&sock);

        let addr = SocketAddrNetlink::new(0, 0);
        rustix::net::bind(&sock, &addr)
            .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "bind NETLINK_NETFILTER"))?;

        // `sock` is dropped (closed, never used) when verification fails.
        let local_pid = Self::verified_port_id(Self::getsockname_port(&sock), ctx)?;

        Ok((sock, local_pid, max_datagram_bytes))
    }

    /// R6 P1-1: the bound socket's kernel port ID as reported by
    /// `getsockname` (test builds may substitute the result via
    /// [`io_fault::install_getsockname`]). A failed call or a non-netlink
    /// address is an error, never "unknown".
    fn getsockname_port(sock: &OwnedFd) -> Result<u32, NftError> {
        const CTX: &str = "getsockname NETLINK_NETFILTER";
        #[cfg(test)]
        if let Some(hooked) = io_fault::getsockname() {
            return hooked.map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, CTX));
        }
        let addr = rustix::net::getsockname(sock)
            .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, CTX))?;
        SocketAddrNetlink::try_from(addr)
            .map(|nl| nl.pid())
            .map_err(|e| {
                NftError::from_os_errno(e, NftErrorKind::Io, "getsockname NETLINK_NETFILTER family")
            })
    }

    /// R6 P1-1: accepts only a successfully read, NON-ZERO port ID; any
    /// failure fails the (re)open closed, so a socket whose replies cannot be
    /// filtered by port is never put into service.
    fn verified_port_id(port: Result<u32, NftError>, ctx: &str) -> Result<NonZeroU32, NftError> {
        let port = port.map_err(|err| {
            NftError::new(
                err.kind(),
                ctx.to_owned(),
                format!("cannot verify the socket's netlink port ID (failing closed): {err}"),
            )
        })?;
        NonZeroU32::new(port).ok_or_else(|| {
            NftError::new(
                NftErrorKind::Io,
                ctx.to_owned(),
                "getsockname reported netlink port ID 0; replies could not be filtered by port \
                 (failing closed)",
            )
        })
    }

    /// Replaces a retired socket with a freshly bound one (new port ID) in
    /// the pinned namespace (R5 P1-1: `socket()` bracketed by namespace
    /// checks); returns it with its own effective send limit (R4 P2).
    #[cold]
    #[inline(never)]
    fn reopen_socket(&self, ctx: &str) -> Result<(NlSock, usize), NftError> {
        #[cfg(test)]
        {
            self.netns
                .create_bracketed(ctx, || {
                    io_fault::reopen().ok_or_else(|| {
                        NftError::new(
                            NftErrorKind::Io,
                            "reopen NETLINK_NETFILTER",
                            "test build: reopen refused",
                        )
                    })
                })
                .and_then(|(fd, port)| {
                    // `port` is the simulated `getsockname` result (`None` =
                    // the call failed); verified exactly like a live reopen,
                    // and `fd` is dropped (closed) when it fails.
                    let port = port.ok_or_else(|| {
                        NftError::from_os_errno(
                            rustix::io::Errno::BADF,
                            NftErrorKind::Io,
                            "getsockname NETLINK_NETFILTER",
                        )
                    });
                    let pid = Self::verified_port_id(port, ctx)?;
                    let limit = Self::send_limit_for(&fd);
                    Ok((NlSock::new(fd, pid), limit))
                })
        }
        #[cfg(not(test))]
        {
            Self::open_socket(&self.netns, ctx)
                .map(|(fd, pid, limit)| (NlSock::new(fd, pid), limit))
        }
    }

    /// Reopens a retired socket, keeping it only when the calling thread was
    /// in the pinned network namespace immediately before AND after
    /// `socket()` (R4 P1-3 / R5 P1-1; a mismatched replacement is closed
    /// before ANY request is sent on it and the backend stays retired), and
    /// adopts its send limit (R4 P2).
    #[cold]
    #[inline(never)]
    fn reopen_checked(&self) -> Result<NlSock, NftError> {
        const CTX: &str = "NetlinkNftBackend: reopen retired socket";
        let (sock, limit) = self
            .reopen_socket(CTX)
            .map_err(|err| NftError::new(err.kind(), CTX, err.to_string()))?;
        // Caller holds the `sock` mutex, so the new limit is published
        // together with the socket that it belongs to.
        self.max_datagram_bytes.store(limit, Ordering::Release);
        Ok(sock)
    }

    /// Runs `op` on the live socket under the backend mutex, first reopening
    /// a socket retired by an earlier call. A socket `op` retires (its queue
    /// could not be verified empty) is closed here, so it is NEVER reused.
    fn with_sock<T>(&self, op: impl FnOnce(&NlSock) -> Result<T, NftError>) -> Result<T, NftError> {
        let mut slot = self.sock.lock().unwrap_or_else(PoisonError::into_inner);
        let sock = match slot.take() {
            Some(sock) => sock,
            None => self.reopen_checked()?,
        };
        let res = op(&sock);
        // A retired socket is dropped (closed) here; a panic in `op` drops it too.
        if !sock.is_retired() {
            *slot = Some(sock);
        }
        res
    }

    /// Configures whether to attach `NFNL_BATCH_GENID` and retry on conflict.
    #[must_use]
    pub const fn with_genid_guard(mut self, enabled: bool, max_retries: usize) -> Self {
        self.use_genid_guard = enabled;
        self.max_genid_retries = max_retries;
        self
    }

    /// Returns the maximum netlink `send()` datagram size enforced by the
    /// current socket (R4 P2: re-derived from a replacement socket's
    /// `SO_SNDBUF` whenever a retired socket is reopened).
    #[inline]
    #[must_use]
    pub fn max_datagram_bytes(&self) -> usize {
        self.max_datagram_bytes.load(Ordering::Acquire)
    }

    /// Sends `msg` as ONE netlink datagram.
    ///
    /// With `ambiguous_on_err`, EVERY failure — including permanent-looking OS
    /// errnos such as `EACCES` / `EPERM` — is [`NftErrorKind::AmbiguousCommit`]:
    /// it is only set once an earlier datagram may already have committed, and
    /// a failed later `send()` proves nothing about that earlier batch.
    fn send_exact(
        sock: &NlSock,
        msg: &[u8],
        ctx: &str,
        ambiguous_on_err: bool,
    ) -> Result<(), NftError> {
        let classify = |e: rustix::io::Errno| {
            if ambiguous_on_err {
                NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    ctx,
                    format!("send failed after a possibly committed batch: {e}"),
                )
            } else {
                NftError::from_os_errno(e, NftErrorKind::Io, ctx)
            }
        };
        // R4 P1-1: a retired socket's queue (or kernel dump state) is not
        // trusted; NO request is ever sent on it.
        if sock.is_retired() {
            return Err(NftError::new(
                if ambiguous_on_err {
                    NftErrorKind::AmbiguousCommit
                } else {
                    NftErrorKind::Io
                },
                ctx,
                "netlink socket retired; refusing to send on it",
            ));
        }
        let mut sent = None;
        for _ in 0..MAX_SEND_EINTR_RETRIES {
            match Self::sys_send(sock, msg, ctx) {
                Ok(n) => {
                    sent = Some(n);
                    break;
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(classify(e)),
            }
        }
        let sent = sent.ok_or_else(|| classify(rustix::io::Errno::INTR))?;
        if sent != msg.len() {
            return Err(NftError::new(
                if ambiguous_on_err {
                    NftErrorKind::AmbiguousCommit
                } else {
                    NftErrorKind::Io
                },
                ctx,
                format!("short netlink send: sent {sent} of {} bytes", msg.len()),
            ));
        }
        Ok(())
    }

    /// Raw `send()`; test builds consult [`io_fault`] first.
    fn sys_send(sock: &NlSock, msg: &[u8], ctx: &str) -> rustix::io::Result<usize> {
        #[cfg(test)]
        if let Some(e) = io_fault::check(io_fault::IoSite::Send(ctx)) {
            return Err(e);
        }
        let _ = ctx;
        rustix::net::send(sock, msg, SendFlags::empty())
    }

    /// Per-datagram reply cap ([`MAX_REPLY_DATAGRAM_BYTES`]; test builds may
    /// lower it per thread).
    #[inline]
    fn reply_datagram_cap() -> usize {
        #[cfg(test)]
        if let Some(cap) = io_fault::reply_cap() {
            return cap;
        }
        MAX_REPLY_DATAGRAM_BYTES
    }

    /// Receives exactly ONE whole datagram into `buf`, first growing `buf`
    /// (`MSG_PEEK | MSG_TRUNC` reports the full datagram length) so a large
    /// `NLMSG_ERROR` echoing its failed request is never truncated and its
    /// error header never lost. Returns `Ok(0)` on EOF.
    ///
    /// R3 P1: a datagram above [`Self::reply_datagram_cap`] is DEQUEUED (a
    /// bounded non-peek `recv` into a small scratch buffer; the kernel
    /// truncates and frees it) before `EMSGSIZE` is returned, so it never
    /// stays at the head of the queue and a drain can keep harvesting the
    /// replies queued behind it. `EMSGSIZE` therefore always means "one
    /// datagram consumed".
    fn recv_whole_datagram(
        sock: &NlSock,
        buf: &mut Vec<u8>,
        flags: RecvFlags,
    ) -> rustix::io::Result<usize> {
        let (_, full) = rustix::net::recv(
            sock,
            buf.as_mut_slice(),
            flags | RecvFlags::PEEK | RecvFlags::TRUNC,
        )?;
        if full > buf.len() {
            if full > Self::reply_datagram_cap() {
                let mut discard = [0u8; OVERSIZED_DISCARD_BYTES];
                rustix::net::recv(sock, &mut discard, flags | RecvFlags::DONTWAIT)?;
                return Err(rustix::io::Errno::MSGSIZE);
            }
            buf.resize(full, 0);
        }
        // The peeked datagram is still at the head of the queue (this socket is
        // only read under the backend mutex), so this consumes it whole.
        let (n, _) = rustix::net::recv(sock, buf.as_mut_slice(), flags | RecvFlags::DONTWAIT)?;
        Ok(n)
    }

    /// Blocking batch-commit reply receive bounded by `deadline` (`SO_RCVTIMEO`
    /// surfaces as `EAGAIN`); test builds consult [`io_fault`] first.
    fn recv_reply(
        sock: &NlSock,
        buf: &mut Vec<u8>,
        deadline: Instant,
    ) -> rustix::io::Result<usize> {
        loop {
            #[cfg(test)]
            if let Some(e) = io_fault::check(io_fault::IoSite::Recv(BATCH_RECV_CTX)) {
                return Err(e);
            }
            match Self::recv_whole_datagram(sock, buf, RecvFlags::empty()) {
                Err(rustix::io::Errno::INTR) if Instant::now() < deadline => {}
                other => return other,
            }
        }
    }

    fn recv_deadline(sock: &NlSock) -> Instant {
        let timeout = sockopt::socket_timeout(sock, Timeout::Recv)
            .ok()
            .flatten()
            .unwrap_or(NFNETLINK_RECV_TIMEOUT);
        Instant::now() + timeout
    }

    fn recv_with_deadline(
        sock: &NlSock,
        recv_buf: &mut [u8],
        deadline: Instant,
        ctx: &str,
        err_kind: NftErrorKind,
        eof_kind: NftErrorKind,
        eof_detail: &str,
    ) -> Result<usize, NftError> {
        loop {
            #[cfg(test)]
            if let Some(e) = io_fault::check(io_fault::IoSite::Recv(ctx)) {
                return Err(NftError::new(err_kind, ctx, e.to_string()));
            }
            match rustix::net::recv(sock, &mut *recv_buf, RecvFlags::empty()) {
                Ok((0, _)) => return Err(NftError::new(eof_kind, ctx, eof_detail)),
                Ok((n, _)) => return Ok(n),
                Err(rustix::io::Errno::INTR) if Instant::now() < deadline => continue,
                Err(e) => return Err(NftError::new(err_kind, ctx, e.to_string())),
            }
        }
    }

    /// Standalone `NFT_MSG_GETGEN`. R3 P2: EVERY post-`send` failure — `recv`
    /// error, timeout, EOF, or a reply decode / kernel error — drains the
    /// receive queue (retiring the socket if that fails) before returning.
    fn get_genid_locked(sock: &NlSock) -> Result<u32, NftError> {
        let (req, seq) = encode_getgen_request()?;
        Self::send_exact(sock, &req, "NFT_MSG_GETGEN send", false)?;
        Self::await_genid_reply(sock, seq).map_err(|err| Self::drain_after_error(sock, err))
    }

    fn await_genid_reply(sock: &NlSock, seq: u32) -> Result<u32, NftError> {
        let deadline = Self::recv_deadline(sock);
        let mut recv_buf = vec![0u8; 4096];
        loop {
            let n = Self::recv_with_deadline(
                sock,
                &mut recv_buf,
                deadline,
                "NFT_MSG_GETGEN recv",
                NftErrorKind::Io,
                NftErrorKind::Protocol,
                "unexpected EOF",
            )?;
            let slice = recv_buf.get(..n).unwrap_or(&recv_buf);
            if let Some(genid) = parse_genid_reply_for_pid(slice, seq, sock.reply_pid())? {
                return Ok(genid);
            }
            if Instant::now() >= deadline {
                return Err(NftError::new(
                    NftErrorKind::Io,
                    "NFT_MSG_GETGEN recv",
                    "timed out awaiting NFT_MSG_NEWGEN reply",
                ));
            }
        }
    }

    /// Sends one `NLM_F_DUMP` request and feeds every reply datagram (each
    /// received whole) to `parse` until it returns `Ok(true)` (`NLMSG_DONE`).
    ///
    /// R3 P2: ANY failure after the request was sent — `recv` error, EOF,
    /// `NLM_F_DUMP_INTR` (`EAGAIN`), a kernel `NLMSG_ERROR`, or a parser error
    /// — drains the receive queue to `EAGAIN` before returning. Every `recv`
    /// lets the kernel queue the next part of a still-running dump, so the
    /// drain also consumes the rest of an interrupted multipart dump through
    /// its `NLMSG_DONE`: the next request never sees its leftovers (nor an
    /// `EBUSY` from a dump still in progress). If the drain fails the socket
    /// is retired.
    ///
    /// R4 P1-2: an empty queue does NOT prove the kernel dump finished —
    /// Linux `af_netlink.c` keeps `cb_running` set when a dump step hits
    /// `ENOBUFS`, and an `EAGAIN` read never resumes it, so the next dump
    /// would fail with `EBUSY`. Recovery therefore also requires observing
    /// the dump's own correlated terminator (`NLMSG_DONE`, or an
    /// `NLMSG_ERROR` whose errno proves the dump never started — R5 P1-3:
    /// NOT `ENOBUFS` — for `(local_pid, seq)`), before or during the drain;
    /// reaching `EAGAIN` without it RETIRES the socket.
    ///
    /// R5 P1-4: `parse` receives the socket's port ID, so a matching-sequence
    /// frame from another port can never complete (or fail) the dump.
    ///
    /// R4 P1-1: an error returned from a retired socket is never
    /// `Kernel { ENOENT }` (it becomes [`NftErrorKind::Io`]), so no caller
    /// can mistake it for an absent table / empty inventory.
    fn run_dump_locked(
        sock: &NlSock,
        req: &[u8],
        seq: u32,
        send_ctx: &str,
        recv_ctx: &str,
        mut parse: impl FnMut(&[u8]) -> Result<bool, NftError>,
    ) -> Result<(), NftError> {
        Self::send_exact(sock, req, send_ctx, false)?;
        let mut recv_buf = vec![0u8; DUMP_RECV_BUF_BYTES];
        let mut terminated = false;
        let res = loop {
            #[cfg(test)]
            if let Some(e) = io_fault::check(io_fault::IoSite::Recv(recv_ctx)) {
                break Err(NftError::from_os_errno(e, NftErrorKind::Io, recv_ctx));
            }
            let n = match Self::recv_whole_datagram(sock, &mut recv_buf, RecvFlags::empty()) {
                Ok(0) => {
                    break Err(NftError::new(
                        NftErrorKind::Protocol,
                        recv_ctx,
                        "unexpected EOF before NLMSG_DONE",
                    ));
                }
                Ok(n) => n,
                Err(e) => break Err(NftError::from_os_errno(e, NftErrorKind::Io, recv_ctx)),
            };
            let dgram = recv_buf.get(..n).unwrap_or(&[]);
            // Scanned independently of `parse`, which may stop at an earlier
            // frame (e.g. `NLM_F_DUMP_INTR`) of this same datagram.
            terminated |= dump_terminator_seen(dgram, seq, sock.port_id());
            match parse(dgram) {
                Ok(true) => break Ok(()),
                Ok(false) => {}
                Err(err) => break Err(err),
            }
        };
        res.map_err(|err| Self::recover_failed_dump(sock, seq, terminated, err))
    }

    /// R4 P1-2: drains after a failed dump and keeps the socket only when the
    /// queue reached `EAGAIN` AND the dump's correlated terminator was seen
    /// (`terminated`, or while draining); otherwise retires it.
    #[cold]
    #[inline(never)]
    fn recover_failed_dump(sock: &NlSock, seq: u32, terminated: bool, err: NftError) -> NftError {
        let local_pid = sock.port_id();
        let mut seen = terminated;
        let mut buf = vec![0u8; BATCH_REPLY_RECV_BUF_BYTES];
        let drained = Self::drain_nonblocking(sock, &mut buf, |dgram| {
            seen |= dump_terminator_seen(dgram, seq, local_pid);
        });
        if !drained {
            return Self::retired_dump_error(&err, "receive queue not verified empty");
        }
        if !seen {
            sock.retire();
            return Self::retired_dump_error(
                &err,
                "dump terminator (NLMSG_DONE, or a pre-start NLMSG_ERROR) never observed; \
                 kernel dump may still be running",
            );
        }
        err
    }

    /// R4 P1-1: annotates a dump error with the socket retirement and turns
    /// `Kernel { ENOENT }` into [`NftErrorKind::Io`] so it can never be
    /// mapped to an empty inventory.
    #[cold]
    #[inline(never)]
    fn retired_dump_error(err: &NftError, reason: &str) -> NftError {
        let kind = match err.kind() {
            NftErrorKind::Kernel {
                errno: ERRNO_ENOENT,
            } => NftErrorKind::Io,
            kind => kind,
        };
        NftError::new(
            kind,
            err.context().to_owned(),
            format!("{} ({reason}; netlink socket retired)", err.detail()),
        )
    }

    fn dump_table_chains_locked(
        sock: &NlSock,
        table: &str,
    ) -> Result<Vec<(String, bool)>, NftError> {
        let (req, seq) = encode_getchain_dump_request(NFPROTO_INET, table)?;
        let mut chains = Vec::new();
        match Self::run_dump_locked(
            sock,
            &req,
            seq,
            "NFT_MSG_GETCHAIN send",
            "NFT_MSG_GETCHAIN recv",
            |dgram| parse_chain_dump_datagram(dgram, seq, sock.reply_pid(), table, &mut chains),
        ) {
            Ok(()) => Ok(chains),
            // R4 P1-1: `ENOENT` means "no such table" only on a socket that
            // is still in service; a retired one propagates its error.
            Err(err)
                if err.kind()
                    == NftErrorKind::Kernel {
                        errno: ERRNO_ENOENT,
                    }
                    && !sock.is_retired() =>
            {
                Ok(Vec::new())
            }
            Err(err) => Err(err),
        }
    }

    /// R4 P1-3: `NFT_MSG_GETTABLE` dump of `family` (`inet` for the
    /// proxy), reduced to `table`'s presence and owner marker. Any netlink error (including `ENOENT`)
    /// is an `Err`, never [`TableOwnerProbe::Absent`].
    fn dump_table_owner_locked(
        sock: &NlSock,
        family: u8,
        table: &str,
    ) -> Result<TableOwnerProbe, NftError> {
        validate_nft_name("table", table)?;
        let (req, seq) = encode_gettable_dump_request(family)?;
        let mut probe = TableOwnerProbe::Absent;
        // R7 P1-1: `Absent` is reported ONLY after a complete, successful
        // family-wide dump (`NLMSG_DONE`) lacking `table`. A family-wide
        // `GETTABLE` dump never legitimately fails with `ENOENT`, so every
        // kernel error — `ENOENT` included — is propagated: mistaking a failed
        // dump for "absent" would let a caller recreate or forget a table it
        // never saw.
        Self::run_dump_locked(
            sock,
            &req,
            seq,
            "NFT_MSG_GETTABLE send",
            "NFT_MSG_GETTABLE recv",
            |dgram| parse_table_dump_datagram(dgram, seq, sock.reply_pid(), table, &mut probe),
        )?;
        Ok(probe)
    }

    fn dump_table_sets_locked(sock: &NlSock, table: &str) -> Result<Vec<String>, NftError> {
        let (req, seq) = encode_getset_dump_request(NFPROTO_INET, table)?;
        let mut sets = Vec::new();
        match Self::run_dump_locked(
            sock,
            &req,
            seq,
            "NFT_MSG_GETSET send",
            "NFT_MSG_GETSET recv",
            |dgram| parse_set_dump_datagram(dgram, seq, sock.reply_pid(), table, &mut sets),
        ) {
            Ok(()) => Ok(sets),
            // R4 P1-1: see `dump_table_chains_locked`.
            Err(err)
                if err.kind()
                    == NftErrorKind::Kernel {
                        errno: ERRNO_ENOENT,
                    }
                    && !sock.is_retired() =>
            {
                Ok(Vec::new())
            }
            Err(err) => Err(err),
        }
    }

    fn list_table_objects_locked(
        &self,
        sock: &NlSock,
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
                        && retries < self.max_genid_retries
                        && !sock.is_retired() =>
                {
                    retries += 1;
                    continue;
                }
                Err(err) => return Err(err),
            };
            // R4 P1-1: never follow up on a socket the chain dump retired.
            if sock.is_retired() {
                return Err(NftError::new(
                    NftErrorKind::Io,
                    "NFT_MSG_GETCHAIN recv",
                    "netlink socket retired after NFT_MSG_GETCHAIN; NFT_MSG_GETSET not sent",
                ));
            }
            let sets = match Self::dump_table_sets_locked(sock, table) {
                Ok(s) => s,
                Err(err)
                    if err.kind()
                        == NftErrorKind::Kernel {
                            errno: ERRNO_EAGAIN,
                        }
                        && retries < self.max_genid_retries
                        && !sock.is_retired() =>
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
        sock: &NlSock,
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
        let (getgen_wire, gen_seq) = encode_getgen_request()?;

        // 1. Send the ENTIRE `NFNL_MSG_BATCH_BEGIN..END` batch in ONE single `send()` datagram!
        // Linux `net/netfilter/nfnetlink.c` processes each `send()` datagram independently,
        // aborts any batch missing `NFNL_MSG_BATCH_END`, and stops parsing the datagram at
        // `NFNL_MSG_BATCH_END`.
        Self::send_exact(
            sock,
            &finalized.wire,
            "nft batch send",
            ambiguous_on_send_err,
        )?;

        let filter = BatchReplyFilter {
            begin_seq: finalized.begin_seq,
            end_seq: finalized.end_seq,
            gen_seq,
            expected_pid: sock.reply_pid(),
        };
        let labels = finalized.msg_labels.as_slice();
        let mut recv_buf = vec![0u8; BATCH_REPLY_RECV_BUF_BYTES];

        // 2. Immediately send a trailing `NFT_MSG_GETGEN` fence datagram.
        // Linux kernels `< 6.10` never ACK `NFNL_MSG_BATCH_END` on success; because both
        // `send()` calls execute synchronously in kernel order onto this socket's FIFO
        // receive queue, all batch `NLMSG_ERROR` messages (if any) are guaranteed to
        // precede `NFT_MSG_NEWGEN(seq = gen_seq)` on BOTH kernels `< 6.10` and `>= 6.10`.
        //
        // R2 P1-1: the batch `send()` above succeeded, so the kernel may ALREADY have
        // committed it. A failed fence `send()` (any errno, `EACCES` / `EPERM` included)
        // says nothing about that batch: it is `AmbiguousCommit` unless a correlated batch
        // `NLMSG_ERROR` already queued by the synchronous batch `send()` proves the batch
        // itself failed.
        if let Err(err) = Self::send_exact(sock, &getgen_wire, FENCE_SEND_CTX, true) {
            return Err(Self::abandon_commit(
                sock,
                &mut recv_buf,
                filter,
                labels,
                None,
                err,
            ));
        }

        Self::await_commit_fence(sock, &mut recv_buf, filter, labels).map(|()| wire_len)
    }

    /// Reads batch replies until the `NFT_MSG_GETGEN` fence completes.
    ///
    /// R2 P1-2: every unclean exit (timeout, `ENOBUFS`, EOF, any other `recv`
    /// error, or a reply decode failure) goes through [`Self::abandon_commit`],
    /// which keeps any correlated batch error already observed (e.g. `ERESTART`,
    /// so the generation-conflict retry still runs) and drains the receive queue
    /// before the socket is reused.
    fn await_commit_fence(
        sock: &NlSock,
        recv_buf: &mut Vec<u8>,
        filter: BatchReplyFilter,
        labels: &[(u32, String)],
    ) -> Result<(), NftError> {
        let deadline = Self::recv_deadline(sock);
        let mut first_err: Option<NftError> = None;
        loop {
            // Post-`send` receive failure: kernel may already have committed the batch!
            let fallback = match Self::recv_reply(sock, recv_buf, deadline) {
                Ok(0) => NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    BATCH_RECV_CTX,
                    "unexpected EOF while awaiting NFT_MSG_NEWGEN batch fence",
                ),
                Ok(n) => {
                    let slice = recv_buf.get(..n).unwrap_or(&[]);
                    match parse_batch_commit_reply(slice, filter, labels, &mut first_err) {
                        Ok(true) => return first_err.map_or(Ok(()), Err),
                        Ok(false) if Instant::now() < deadline => continue,
                        Ok(false) => NftError::new(
                            NftErrorKind::AmbiguousCommit,
                            BATCH_RECV_CTX,
                            "timed out awaiting NFT_MSG_NEWGEN batch fence",
                        ),
                        Err(e) => NftError::new(
                            NftErrorKind::AmbiguousCommit,
                            "nft batch reply decode",
                            e.to_string(),
                        ),
                    }
                }
                // `ENOBUFS`: the kernel dropped replies (a batch error, or the fence
                // reply itself) — success can no longer be proven. `EMSGSIZE`: an
                // over-cap reply was dequeued unread (R3 P1); the drain below still
                // harvests every correlated reply queued behind it.
                Err(e) => NftError::new(
                    NftErrorKind::AmbiguousCommit,
                    BATCH_RECV_CTX,
                    format!("receive failed awaiting NFT_MSG_NEWGEN batch fence: {e}"),
                ),
            };
            return Err(Self::abandon_commit(
                sock, recv_buf, filter, labels, first_err, fallback,
            ));
        }
    }

    /// Unclean batch-commit exit: drains the socket receive queue down to
    /// `EAGAIN`, harvesting correlated batch errors from every drained reply, and
    /// returns the first correlated batch error observed (before or during the
    /// drain), else `fallback` (always [`NftErrorKind::AmbiguousCommit`]).
    ///
    /// Both batch-commit `send()`s run synchronously in the kernel, so every reply
    /// they produce is already queued (or was dropped) when this runs. Emptying
    /// the queue clears Linux `NETLINK_S_CONGESTED` (`netlink_rcv_wake()` runs on
    /// every `recvmsg()`, the final `EAGAIN` one included), so the next request's
    /// replies are not dropped on a still-congested socket.
    fn abandon_commit(
        sock: &NlSock,
        recv_buf: &mut Vec<u8>,
        filter: BatchReplyFilter,
        labels: &[(u32, String)],
        mut first_err: Option<NftError>,
        fallback: NftError,
    ) -> NftError {
        let drained = Self::drain_nonblocking(sock, recv_buf, |dgram| {
            // A malformed drained datagram cannot name a batch error; skip it.
            let _ = parse_batch_commit_reply(dgram, filter, labels, &mut first_err).ok();
        });
        let err = first_err.unwrap_or(fallback);
        if drained {
            err
        } else {
            Self::note_retired(&err)
        }
    }

    /// Non-blocking drain of every queued datagram, passing each to `on_dgram`.
    ///
    /// `ENOBUFS` (a reported overrun), `EINTR`, and `EMSGSIZE` (an over-cap
    /// datagram that [`Self::recv_whole_datagram`] already dequeued) keep
    /// draining, so replies queued behind them are still harvested. Returns
    /// `true` once the queue is verified empty (`EAGAIN`).
    ///
    /// R3 P1: anything else — a hard `recv` error, EOF (the peer is gone), or
    /// [`MAX_ABORT_DRAIN_READS`] exhausted — leaves the queue unverified, so the
    /// socket is RETIRED ([`NetlinkNftBackend::with_sock`] closes it and the
    /// next call reopens a fresh one) and `false` is returned.
    fn drain_nonblocking(
        sock: &NlSock,
        recv_buf: &mut Vec<u8>,
        mut on_dgram: impl FnMut(&[u8]),
    ) -> bool {
        for _ in 0..MAX_ABORT_DRAIN_READS {
            #[cfg(test)]
            if let Some(e) = io_fault::check(io_fault::IoSite::Drain) {
                if e == rustix::io::Errno::AGAIN {
                    return true;
                }
                break;
            }
            match Self::recv_whole_datagram(sock, recv_buf, RecvFlags::DONTWAIT) {
                Err(rustix::io::Errno::AGAIN) => return true,
                Ok(0) => break,
                Ok(n) => on_dgram(recv_buf.get(..n).unwrap_or(&[])),
                Err(
                    rustix::io::Errno::INTR
                    | rustix::io::Errno::NOBUFS
                    | rustix::io::Errno::MSGSIZE,
                ) => {}
                Err(_) => break,
            }
        }
        sock.retire();
        false
    }

    /// R2 P1-2 / R3 P2: a request that failed after its `send()` (timeout,
    /// `ENOBUFS`, EOF, decode error, interrupted dump, ...) may leave replies
    /// queued; drain them so the reused socket starts empty (and no longer
    /// `NETLINK_S_CONGESTED`) for the next request, or retire it.
    #[cold]
    #[inline(never)]
    fn drain_after_error(sock: &NlSock, err: NftError) -> NftError {
        let mut buf = vec![0u8; BATCH_REPLY_RECV_BUF_BYTES];
        if Self::drain_nonblocking(sock, &mut buf, |_| {}) {
            err
        } else {
            Self::note_retired(&err)
        }
    }

    /// Annotates `err` (same kind and context) with the socket retirement.
    #[cold]
    #[inline(never)]
    fn note_retired(err: &NftError) -> NftError {
        NftError::new(
            err.kind(),
            err.context().to_owned(),
            format!(
                "{} (receive queue not verified empty; netlink socket retired)",
                err.detail()
            ),
        )
    }

    fn commit_single_with_retry_locked(
        &self,
        sock: &NlSock,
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
                self.max_datagram_bytes(),
                prior_batches_committed,
            ) {
                Ok(wire_bytes) => return Ok((wire_bytes, retries)),
                // Retry only on a socket whose queue was verified empty.
                Err(err)
                    if err.is_genid_conflict()
                        && retries < self.max_genid_retries
                        && !sock.is_retired() =>
                {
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

impl NetlinkNftBackend {
    /// [`NftBackend::probe_table_owner`] for a table of any nftables
    /// `family` (e.g. `NFPROTO_IPV4` for an `ip` table): whether it exists
    /// and its `NFTA_TABLE_USERDATA` owner marker. A failed dump is an
    /// `Err`, never [`TableOwnerProbe::Absent`].
    ///
    /// # Errors
    /// The netlink error (after the usual `EAGAIN` dump retries).
    pub fn probe_table_owner_in(
        &self,
        family: u8,
        table: &str,
    ) -> Result<TableOwnerProbe, NftError> {
        self.with_sock(|sock| {
            let mut retries = 0usize;
            loop {
                match Self::dump_table_owner_locked(sock, family, table) {
                    Err(err)
                        if err.kind()
                            == NftErrorKind::Kernel {
                                errno: ERRNO_EAGAIN,
                            }
                            && retries < self.max_genid_retries
                            && !sock.is_retired() =>
                    {
                        retries += 1;
                    }
                    other => return other,
                }
            }
        })
    }

    /// Every chain of every nftables table of `family` (`NFPROTO_UNSPEC` /
    /// [`crate::wire::AF_UNSPEC`] = all families), with hook, priority,
    /// type and policy: read-only, for host diagnostics such as a Docker /
    /// ufw `ip filter FORWARD` chain whose policy is drop. Tables written
    /// by iptables-legacy (x_tables) are not nftables and never appear.
    ///
    /// # Errors
    /// The netlink dump error (an interrupted dump is retried like
    /// [`Self::probe_table_owner_in`]).
    pub fn list_all_chains(&self, family: u8) -> Result<Vec<ChainInfo>, NftError> {
        self.with_sock(|sock| {
            let mut retries = 0usize;
            loop {
                let (req, seq) = encode_getchain_dump_all_request(family)?;
                let mut chains = Vec::new();
                match Self::run_dump_locked(
                    sock,
                    &req,
                    seq,
                    "NFT_MSG_GETCHAIN send",
                    "NFT_MSG_GETCHAIN recv",
                    |dgram| {
                        parse_chain_info_dump_datagram(dgram, seq, sock.reply_pid(), &mut chains)
                    },
                ) {
                    Ok(()) => return Ok(chains),
                    Err(err)
                        if err.kind()
                            == NftErrorKind::Kernel {
                                errno: ERRNO_EAGAIN,
                            }
                            && retries < self.max_genid_retries
                            && !sock.is_retired() =>
                    {
                        retries += 1;
                    }
                    Err(err) => return Err(err),
                }
            }
        })
    }

    /// Creates the default conntrack cleaner's raw socket (test builds may
    /// substitute it via [`io_fault`]).
    fn conntrack_socket() -> Result<OwnedFd, NftError> {
        #[cfg(test)]
        if let Some(hooked) = io_fault::ct_socket() {
            return hooked.ok_or_else(|| {
                NftError::new(
                    NftErrorKind::Io,
                    "open ctnetlink socket",
                    "test build: conntrack socket refused",
                )
            });
        }
        NetlinkConntrackCleaner::new_socket()
    }

    /// R6 P1-2: creates one `NETLINK_ROUTE` discovery socket, kept only when
    /// the calling thread is in the pinned namespace `pin` immediately before
    /// AND immediately after `socket()` (a socket created across a namespace
    /// switch is closed unused); a mismatch is returned as the error.
    fn open_route_socket_in(pin: &NetnsPin) -> Result<OwnedFd, NftError> {
        const CTX: &str = "NetlinkNftBackend: open NETLINK_ROUTE discovery socket";
        pin.create_bracketed(CTX, Self::route_socket)
            .map_err(|err| NftError::new(err.kind(), CTX, err.to_string()))
    }

    /// Creates a raw `NETLINK_ROUTE` socket (test builds may substitute it
    /// via [`io_fault::install_route_socket`]).
    fn route_socket() -> Result<OwnedFd, NftError> {
        #[cfg(test)]
        if let Some(hooked) = io_fault::route_socket() {
            return hooked.ok_or_else(|| {
                NftError::new(
                    NftErrorKind::Io,
                    "open NETLINK_ROUTE",
                    "test build: route socket refused",
                )
            });
        }
        crate::conntrack::new_route_socket()
    }
}

impl NftBackend for NetlinkNftBackend {
    fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
        if txn.is_empty() {
            return Ok(CommitStats::default());
        }
        let probe_len = txn.encode(self.use_genid_guard.then_some(0))?.wire.len();
        let (elements_added, elements_removed) = txn.element_counts();
        let (wire_bytes, retries) = self.with_sock(|sock| {
            // Verify the pre-packed atomic batch fits in ONE single netlink datagram
            // before sending anything (GETGEN included) — NEVER repack or split an atomic
            // batch across datagrams! R5 P2: checked under the socket mutex AFTER any
            // reopen, against the limit of the socket that will carry the batch, so a
            // retired socket's stale (smaller) limit never blocks its replacement.
            let limit = self.max_datagram_bytes();
            if probe_len > limit {
                return Err(NftError::new(
                    NftErrorKind::InvalidInput,
                    "NetlinkNftBackend::apply_transaction",
                    format!(
                        "atomic batch wire size {probe_len} exceeds max_datagram_bytes {limit}"
                    ),
                ));
            }
            self.commit_single_with_retry_locked(sock, txn, false)
        })?;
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
        let wire_bytes = self.with_sock(|sock| {
            Self::commit_once_locked(sock, txn, Some(genid), self.max_datagram_bytes(), false)
        })?;
        Ok(CommitStats {
            ops: txn.len(),
            elements_added,
            elements_removed,
            wire_bytes,
            retries: 0,
        })
    }

    fn get_genid(&self) -> Result<u32, NftError> {
        self.with_sock(Self::get_genid_locked)
    }

    fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
        self.with_sock(|sock| self.list_table_objects_locked(sock, table))
    }

    fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
        self.probe_table_owner_in(NFPROTO_INET, table)
    }

    fn list_set_keys(&self, table: &str, set: &str) -> Result<Vec<Vec<u8>>, NftError> {
        self.with_sock(|sock| {
            let (req, seq) = encode_getsetelem_dump_request(NFPROTO_INET, table, set)?;
            let mut keys = Vec::new();
            Self::run_dump_locked(
                sock,
                &req,
                seq,
                "NFT_MSG_GETSETELEM send",
                "NFT_MSG_GETSETELEM recv",
                |dgram| {
                    parse_setelem_dump_datagram(dgram, seq, sock.reply_pid(), table, set, &mut keys)
                },
            )?;
            Ok(keys)
        })
    }

    fn max_datagram_bytes(&self) -> usize {
        self.max_datagram_bytes()
    }

    fn default_conntrack_cleaner(&self) -> Result<Option<Box<dyn ConntrackCleaner>>, NftError> {
        // R4 P1-3 / R5 P1-1: conntrack must target the same (pinned)
        // namespace as nf_tables; its `socket()` is bracketed like ours.
        const CTX: &str = "NetlinkNftBackend: open default conntrack cleaner";
        let cleaner = NetlinkConntrackCleaner::open_via(|| {
            self.netns
                .create_bracketed(CTX, Self::conntrack_socket)
                .map_err(|err| NftError::new(err.kind(), CTX, err.to_string()))
        })?;
        Ok(Some(Box::new(cleaner)))
    }

    fn route_socket_opener(&self) -> Option<RouteSocketOpener> {
        // R6 P1-2: route/address discovery for conntrack eviction must read
        // the SAME (pinned) namespace nf_tables and conntrack act on.
        let pin = Arc::clone(&self.netns);
        Some(Arc::new(move || Self::open_route_socket_in(&pin)))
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

    fn list_set_keys(&self, table: &str, set: &str) -> Result<Vec<Vec<u8>>, NftError> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .state
            .tables
            .get(&(NFPROTO_INET, table.to_owned()))
            .and_then(|t| t.sets.get(set))
            .map(|s| s.elements.keys().cloned().collect())
            .unwrap_or_default())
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
    use crate::transaction::split_transaction_into_batches;
    use crate::wire::{
        AF_UNSPEC, NFPROTO_INET, NFT_MSG_GETGEN, NFT_MSG_NEWCHAIN, NFT_MSG_NEWGEN, NFT_MSG_NEWSET,
        NFT_MSG_NEWTABLE, NFTA_TABLE_USERDATA, NLM_F_ACK, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR,
        NLMSG_HDRLEN, SetElem, finalize_nlmsg_at, nft_msg_type, push_nfgenmsg, push_nla,
        push_nla_be32, push_nla_str, push_nlmsghdr,
    };
    use rustix::net::SocketFlags;

    fn build_nlmsg_err_with_pid(seq: u32, pid: u32, errno: i32) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        out.extend_from_slice(&36u32.to_ne_bytes());
        out.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&pid.to_ne_bytes());
        out.extend_from_slice(&errno.to_ne_bytes());
        out.extend_from_slice(&[0u8; 16]);
        out
    }

    fn build_newgen_with_pid(seq: u32, pid: u32, genid: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(28);
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&nft_msg_type(NFT_MSG_NEWGEN).to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&pid.to_ne_bytes());
        push_nfgenmsg(&mut out, AF_UNSPEC, 0);
        push_nla_be32(&mut out, 1, genid).expect("NFTA_GEN_ID");
        finalize_nlmsg_at(&mut out, 0).expect("finalize NEWGEN");
        out
    }

    fn recv_datagram_headers(
        fd: &OwnedFd,
        buf: &mut [u8],
    ) -> Option<Vec<crate::wire::DecodedFrameHeader>> {
        let (n, _) = rustix::net::recv(fd, &mut *buf, RecvFlags::empty()).ok()?;
        if n == 0 {
            return None;
        }
        let dgram = buf.get(..n).unwrap_or(&[]);
        Some(decode_batch_headers(dgram).expect("valid nlmsghdr framing"))
    }

    /// R6 P1-1: port ID of every test socket built without an explicit one
    /// (a live socket always has a verified non-zero port ID).
    const TEST_PORT_ID: u32 = 0x5eed;

    /// `pid` as a live socket's (non-zero) port ID.
    fn test_port(pid: u32) -> NonZeroU32 {
        NonZeroU32::new(pid).expect("non-zero test port ID")
    }

    /// R6 P1-1: `dgram` with [`TEST_PORT_ID`] stamped as the `nlmsg_pid` of
    /// every well-formed frame addressed to port 0 (the frame builders'
    /// default) — the kernel addresses unicast replies to the requesting
    /// socket's port. Frames carrying an explicit port are left unchanged;
    /// stamping stops at the first malformed frame.
    fn stamp_test_port(dgram: &[u8]) -> Vec<u8> {
        let mut out = dgram.to_vec();
        let mut offset = 0usize;
        while let Some(rest) = out.get_mut(offset..) {
            let rest_len = rest.len();
            let Some(hdr) = rest.first_chunk_mut::<NLMSG_HDRLEN>() else {
                break;
            };
            let [l0, l1, l2, l3, ..] = *hdr;
            let nl_len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
            if nl_len < NLMSG_HDRLEN || nl_len > rest_len {
                break;
            }
            if let Some(pid) = hdr.get_mut(12..16) {
                if pid.iter().all(|&b| b == 0) {
                    pid.copy_from_slice(&TEST_PORT_ID.to_ne_bytes());
                }
            }
            offset = offset.saturating_add(align4(nl_len));
        }
        out
    }

    /// Fake-kernel `send()`: [`stamp_test_port`], then send.
    fn kernel_send(fd: &OwnedFd, dgram: &[u8], flags: SendFlags) -> rustix::io::Result<usize> {
        rustix::net::send(fd, &stamp_test_port(dgram), flags)
    }

    /// The test thread's real network-namespace identity (no hook installed).
    fn test_netns() -> NetnsId {
        NetnsId::current().expect("read /proc/thread-self/ns/net")
    }

    /// Pins the test thread's real network namespace (no hook installed).
    fn test_pin() -> Arc<NetnsPin> {
        Arc::new(NetnsPin::pin_current().expect("pin /proc/thread-self/ns/net"))
    }

    fn simple_table_txn(name: &str) -> NftTransaction {
        let mut txn = NftTransaction::new();
        txn.push(NftOp::AddTable {
            family: NFPROTO_INET,
            name: name.to_owned(),
        });
        txn
    }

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
            sock: Mutex::new(Some(NlSock::new(client_fd, test_port(TEST_PORT_ID)))),
            use_genid_guard: false,
            max_genid_retries: 0,
            max_datagram_bytes: AtomicUsize::new(max_dgram),
            netns: test_pin(),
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
                    "every batch datagram MUST end with NFNL_MSG_BATCH_END"
                );
                assert_eq!(
                    end_hdr.flags & NLM_F_ACK,
                    0,
                    "NFNL_MSG_BATCH_END omits NLM_F_ACK for uniform < 6.10 / >= 6.10 behavior"
                );
                datagram_count += 1;

                // Immediately receives the trailing `NFT_MSG_GETGEN` fence datagram.
                let gen_hdrs = recv_datagram_headers(&server_fd, &mut buf)
                    .expect("expected trailing NFT_MSG_GETGEN fence datagram");
                assert_eq!(gen_hdrs.len(), 1);
                let gen_hdr = gen_hdrs.first().expect("getgen header");
                assert_eq!(gen_hdr.msg_type, nft_msg_type(NFT_MSG_GETGEN));
                assert_eq!(gen_hdr.flags, NLM_F_REQUEST);

                // Simulate Linux < 6.10: NO `BATCH_END` ACK, only `NFT_MSG_NEWGEN`.
                let reply = build_newgen_with_pid(
                    gen_hdr.seq,
                    0,
                    u32::try_from(datagram_count).unwrap_or(1),
                );
                kernel_send(&server_fd, &reply, SendFlags::empty()).expect("send newgen");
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
                sock: Mutex::new(Some(NlSock::new(client_fd, test_port(TEST_PORT_ID)))),
                use_genid_guard: false,
                max_genid_retries: 1,
                max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
                netns: test_pin(),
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
                kernel_send(&server_fd, &ch_reply, SendFlags::empty()).expect("send chains");

                // Reply to NFT_MSG_GETSET.
                let seq_set = read_seq(&server_fd);
                let mut set_reply = Vec::new();
                let s3 = push_nlmsghdr(&mut set_reply, nft_msg_type(NFT_MSG_NEWSET), 0, seq_set);
                push_nfgenmsg(&mut set_reply, NFPROTO_INET, 0);
                push_nla_str(&mut set_reply, 1, "rustkube_proxy").expect("tbl");
                push_nla_str(&mut set_reply, 2, "svc_vmap_v4").expect("name");
                finalize_nlmsg_at(&mut set_reply, s3).expect("fin3");
                set_reply.extend_from_slice(&build_done(seq_set));
                kernel_send(&server_fd, &set_reply, SendFlags::empty()).expect("send sets");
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
                sock: Mutex::new(Some(NlSock::new(client_fd, test_port(TEST_PORT_ID)))),
                use_genid_guard: false,
                max_genid_retries: 1,
                max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
                netns: test_pin(),
            };
            let t = std::thread::spawn(move || {
                let seq_ch = read_seq(&server_fd);
                let reply = build_err(seq_ch, -ERRNO_ENOENT);
                kernel_send(&server_fd, &reply, SendFlags::empty()).expect("send enoent");
                let seq_set = read_seq(&server_fd);
                let reply2 = build_err(seq_set, -ERRNO_ENOENT);
                kernel_send(&server_fd, &reply2, SendFlags::empty()).expect("send enoent2");
                // Kept open: a peer hang-up (EOF) during the post-error
                // drain would (correctly) retire the socket, and a retired
                // socket's `ENOENT` is an error (R4 P1-1).
                server_fd
            });
            let inv = backend
                .list_table_objects("rustkube_proxy")
                .expect("ENOENT yields empty inventory");
            let _server_fd = t.join().expect("server");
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
                sock: Mutex::new(Some(NlSock::new(client_fd, test_port(TEST_PORT_ID)))),
                use_genid_guard: true,
                max_genid_retries: 1,
                max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
                netns: test_pin(),
            };
            let t = std::thread::spawn(move || {
                let seq = read_seq(&server_fd);
                let reply = build_err(seq, -ERRNO_EINVAL);
                kernel_send(&server_fd, &reply, SendFlags::empty()).expect("send einval");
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
                sock: Mutex::new(Some(NlSock::new(client_fd, test_port(TEST_PORT_ID)))),
                use_genid_guard: false,
                max_genid_retries: 1,
                max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
                netns: test_pin(),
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
            kernel_send(&server_fd, &reply, SendFlags::empty()).expect("send enoent");
            // Kept open so the post-error drain ends at `EAGAIN`, not EOF.
            server_fd
        });
        let res = backend.probe_table_owner("rustkube_proxy");
        let _server_fd = t.join().expect("server");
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
                kernel_send(&server_fd, &reply, SendFlags::empty()).expect("send dump");
            });
            let probe = backend
                .probe_table_owner("rustkube_proxy")
                .expect("complete dump probes cleanly");
            t.join().expect("server");
            assert_eq!(probe, expect);
        }
    }

    #[test]
    fn e1_kernel_lt_6_10_success_without_batch_end_ack_drains_socket_cleanly() {
        let (client_fd, server_fd) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        let port_id = 4242u32;
        let backend = NetlinkNftBackend {
            sock: Mutex::new(Some(NlSock::new(client_fd, test_port(port_id)))),
            use_genid_guard: false,
            max_genid_retries: 0,
            max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
            netns: test_pin(),
        };

        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            for genid in [11u32, 12u32] {
                let batch_hdrs =
                    recv_datagram_headers(&server_fd, &mut buf).expect("batch datagram");
                assert_eq!(
                    batch_hdrs.first().map(|h| h.msg_type),
                    Some(NFNL_MSG_BATCH_BEGIN)
                );
                let end_hdr = batch_hdrs.last().expect("end header");
                assert_eq!(end_hdr.msg_type, NFNL_MSG_BATCH_END);
                assert_eq!(end_hdr.flags & NLM_F_ACK, 0);

                let gen_hdrs = recv_datagram_headers(&server_fd, &mut buf).expect("getgen fence");
                assert_eq!(gen_hdrs.len(), 1);
                let gen_hdr = gen_hdrs.first().expect("getgen header");
                assert_eq!(gen_hdr.msg_type, nft_msg_type(NFT_MSG_GETGEN));
                assert_eq!(gen_hdr.flags, NLM_F_REQUEST);

                // Kernel < 6.10 emits NO `BATCH_END` ACK, only `NFT_MSG_NEWGEN`.
                let newgen = build_newgen_with_pid(gen_hdr.seq, port_id, genid);
                rustix::net::send(&server_fd, &newgen, SendFlags::empty()).expect("send newgen");
            }
            // Follow-up standalone `get_genid()` proves the socket has zero leftover bytes.
            let standalone = recv_datagram_headers(&server_fd, &mut buf).expect("standalone gen");
            let standalone_hdr = standalone.first().expect("standalone header");
            assert_eq!(standalone_hdr.msg_type, nft_msg_type(NFT_MSG_GETGEN));
            let reply = build_newgen_with_pid(standalone_hdr.seq, port_id, 12);
            rustix::net::send(&server_fd, &reply, SendFlags::empty()).expect("send standalone");
        });

        let txn = simple_table_txn("rk_lt610");
        backend
            .apply_transaction(&txn)
            .expect("first <6.10 batch commits without BATCH_END ACK");
        backend
            .apply_transaction(&txn)
            .expect("second <6.10 batch commits on same socket");
        assert_eq!(backend.get_genid().expect("get_genid"), 12);
        server.join().expect("server thread");
    }

    #[test]
    fn e1_kernel_ge_6_10_batch_end_ack_plus_newgen_coalesced_and_split_drains_cleanly() {
        let (client_fd, server_fd) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        let port_id = 6100u32;
        let backend = NetlinkNftBackend {
            sock: Mutex::new(Some(NlSock::new(client_fd, test_port(port_id)))),
            use_genid_guard: false,
            max_genid_retries: 0,
            max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
            netns: test_pin(),
        };

        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];

            // Batch 1: `BATCH_END` ACK (errno=0) + `NFT_MSG_NEWGEN` arrive in SEPARATE `recv`s.
            let b1 = recv_datagram_headers(&server_fd, &mut buf).expect("batch 1");
            let end1 = b1.last().expect("end 1").seq;
            let g1 = recv_datagram_headers(&server_fd, &mut buf).expect("getgen 1");
            let g1_seq = g1.first().expect("g1 hdr").seq;
            let ack1 = build_nlmsg_err_with_pid(end1, port_id, 0);
            let newgen1 = build_newgen_with_pid(g1_seq, port_id, 21);
            rustix::net::send(&server_fd, &ack1, SendFlags::empty()).expect("send ack 1");
            rustix::net::send(&server_fd, &newgen1, SendFlags::empty()).expect("send newgen 1");

            // Batch 2: `BATCH_END` ACK (errno=0) + `NFT_MSG_NEWGEN` COALESCED in ONE `recv`.
            let b2 = recv_datagram_headers(&server_fd, &mut buf).expect("batch 2");
            let end2 = b2.last().expect("end 2").seq;
            let g2 = recv_datagram_headers(&server_fd, &mut buf).expect("getgen 2");
            let g2_seq = g2.first().expect("g2 hdr").seq;
            let mut coalesced = build_nlmsg_err_with_pid(end2, port_id, 0);
            coalesced.extend_from_slice(&build_newgen_with_pid(g2_seq, port_id, 22));
            rustix::net::send(&server_fd, &coalesced, SendFlags::empty()).expect("send coalesced");

            // Follow-up `get_genid()` proves neither split nor coalesced left unread bytes.
            let g3 = recv_datagram_headers(&server_fd, &mut buf).expect("standalone getgen");
            let g3_seq = g3.first().expect("g3 hdr").seq;
            let newgen3 = build_newgen_with_pid(g3_seq, port_id, 22);
            rustix::net::send(&server_fd, &newgen3, SendFlags::empty()).expect("send newgen 3");
        });

        let txn = simple_table_txn("rk_ge610");
        backend
            .apply_transaction(&txn)
            .expect("split BATCH_END ACK + NEWGEN succeeds");
        backend
            .apply_transaction(&txn)
            .expect("coalesced BATCH_END ACK + NEWGEN succeeds");
        assert_eq!(backend.get_genid().expect("get_genid"), 22);
        server.join().expect("server thread");
    }

    #[test]
    fn e1_inner_batch_errors_surface_cleanly_and_drain_trailing_newgen_without_desync() {
        for (coalesced, errno) in [
            (false, ERRNO_EEXIST),
            (true, ERRNO_ENOENT),
            (false, ERRNO_EINVAL),
        ] {
            let (client_fd, server_fd) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let port_id = 7777u32;
            let backend = NetlinkNftBackend {
                sock: Mutex::new(Some(NlSock::new(client_fd, test_port(port_id)))),
                use_genid_guard: false,
                max_genid_retries: 0,
                max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
                netns: test_pin(),
            };

            let server = std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];

                // Batch 1 fails on inner op (index 1), followed by `NFT_MSG_NEWGEN`.
                let b1 = recv_datagram_headers(&server_fd, &mut buf).expect("batch 1");
                let inner_seq = b1.get(1).expect("inner op header").seq;
                let g1 = recv_datagram_headers(&server_fd, &mut buf).expect("getgen 1");
                let g1_seq = g1.first().expect("g1 hdr").seq;
                let err_msg = build_nlmsg_err_with_pid(inner_seq, port_id, -errno);
                let newgen1 = build_newgen_with_pid(g1_seq, port_id, 50);
                if coalesced {
                    let mut combined = err_msg;
                    combined.extend_from_slice(&newgen1);
                    rustix::net::send(&server_fd, &combined, SendFlags::empty())
                        .expect("send combined err + newgen");
                } else {
                    rustix::net::send(&server_fd, &err_msg, SendFlags::empty())
                        .expect("send inner err");
                    rustix::net::send(&server_fd, &newgen1, SendFlags::empty())
                        .expect("send trailing newgen");
                }

                // Batch 2 on the SAME socket must receive its own reply with zero desync.
                let _b2 = recv_datagram_headers(&server_fd, &mut buf).expect("batch 2");
                let g2 = recv_datagram_headers(&server_fd, &mut buf).expect("getgen 2");
                let g2_seq = g2.first().expect("g2 hdr").seq;
                let newgen2 = build_newgen_with_pid(g2_seq, port_id, 51);
                rustix::net::send(&server_fd, &newgen2, SendFlags::empty()).expect("send newgen 2");
            });

            let txn = simple_table_txn("rk_err_test");
            let err = backend
                .apply_transaction(&txn)
                .expect_err("inner batch error must fail commit");
            assert_eq!(err.kind(), NftErrorKind::Kernel { errno });
            assert!(
                err.context().contains("NEWTABLE rk_err_test"),
                "expected inner op label in error context, got: {}",
                err.context()
            );

            // Second commit on the same socket proves trailing `NEWGEN` was drained!
            backend
                .apply_transaction(&txn)
                .expect("next batch on same socket succeeds without desync");
            server.join().expect("server thread");
        }
    }

    #[test]
    fn e1_pid_and_stale_seq_filtering_and_genid_conflict_retry_on_same_socket() {
        let (client_fd, server_fd) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        let port_id = 9001u32;
        let backend = NetlinkNftBackend {
            sock: Mutex::new(Some(NlSock::new(client_fd, test_port(port_id)))),
            use_genid_guard: true,
            max_genid_retries: 2,
            max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
            netns: test_pin(),
        };

        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];

            // Attempt 1: pre-batch GETGEN -> genid = 100.
            let pre1 = recv_datagram_headers(&server_fd, &mut buf).expect("pre getgen 1");
            let pre1_seq = pre1.first().expect("pre1 hdr").seq;
            // Send wrong-pid NEWGEN first (must be ignored), then matching-pid NEWGEN.
            let wrong_pid_gen = build_newgen_with_pid(pre1_seq, port_id + 1, 999);
            rustix::net::send(&server_fd, &wrong_pid_gen, SendFlags::empty())
                .expect("send wrong pid gen");
            let ok_pre1 = build_newgen_with_pid(pre1_seq, port_id, 100);
            rustix::net::send(&server_fd, &ok_pre1, SendFlags::empty()).expect("send pre1 gen");

            // Attempt 1 batch -> kernel rejects BATCH_BEGIN with -ERESTART + trailing NEWGEN.
            let b1 = recv_datagram_headers(&server_fd, &mut buf).expect("batch 1");
            let begin1 = b1.first().expect("begin 1").seq;
            let fence1 = recv_datagram_headers(&server_fd, &mut buf).expect("fence 1");
            let fence1_seq = fence1.first().expect("fence1 hdr").seq;
            let erestart = build_nlmsg_err_with_pid(begin1, port_id, -ERRNO_ERESTART);
            let fence1_reply = build_newgen_with_pid(fence1_seq, port_id, 101);
            rustix::net::send(&server_fd, &erestart, SendFlags::empty()).expect("send erestart");
            rustix::net::send(&server_fd, &fence1_reply, SendFlags::empty())
                .expect("send fence1 newgen");

            // Attempt 2: pre-batch GETGEN -> genid = 101.
            let pre2 = recv_datagram_headers(&server_fd, &mut buf).expect("pre getgen 2");
            let pre2_seq = pre2.first().expect("pre2 hdr").seq;
            let ok_pre2 = build_newgen_with_pid(pre2_seq, port_id, 101);
            rustix::net::send(&server_fd, &ok_pre2, SendFlags::empty()).expect("send pre2 gen");

            // Attempt 2 batch -> inject wrong-pid error + stale-seq error + wrong-pid NEWGEN,
            // then real matching-pid NEWGEN!
            let b2 = recv_datagram_headers(&server_fd, &mut buf).expect("batch 2");
            let inner2 = b2.get(1).expect("inner 2").seq;
            let fence2 = recv_datagram_headers(&server_fd, &mut buf).expect("fence 2");
            let fence2_seq = fence2.first().expect("fence2 hdr").seq;
            let noise_wrong_pid_err = build_nlmsg_err_with_pid(inner2, port_id + 1, -ERRNO_ENOENT);
            let noise_stale_seq_err =
                build_nlmsg_err_with_pid(begin1.wrapping_sub(10), port_id, -ERRNO_EEXIST);
            let noise_wrong_pid_gen = build_newgen_with_pid(fence2_seq, port_id + 1, 777);
            let real_fence2 = build_newgen_with_pid(fence2_seq, port_id, 102);
            rustix::net::send(&server_fd, &noise_wrong_pid_err, SendFlags::empty())
                .expect("send wrong pid err");
            rustix::net::send(&server_fd, &noise_stale_seq_err, SendFlags::empty())
                .expect("send stale seq err");
            rustix::net::send(&server_fd, &noise_wrong_pid_gen, SendFlags::empty())
                .expect("send wrong pid newgen");
            rustix::net::send(&server_fd, &real_fence2, SendFlags::empty())
                .expect("send real fence2");
        });

        let txn = simple_table_txn("rk_retry");
        let stats = backend
            .apply_transaction(&txn)
            .expect("genid conflict retries and succeeds cleanly");
        assert_eq!(stats.retries, 1);
        server.join().expect("server thread");
    }

    #[test]
    fn e1_respects_recv_timeout_and_handles_getgen_fence_error() {
        // 1. Timeout when mock kernel never replies to `NFT_MSG_GETGEN`.
        {
            let (client_fd, server_fd) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            sockopt::set_socket_timeout(&client_fd, Timeout::Recv, Some(Duration::from_millis(80)))
                .expect("set short recv timeout");
            let backend = NetlinkNftBackend {
                sock: Mutex::new(Some(NlSock::new(client_fd, test_port(TEST_PORT_ID)))),
                use_genid_guard: false,
                max_genid_retries: 0,
                max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
                netns: test_pin(),
            };
            let start = Instant::now();
            let err = backend
                .apply_transaction(&simple_table_txn("rk_timeout"))
                .expect_err("missing NEWGEN must time out");
            assert_eq!(err.kind(), NftErrorKind::AmbiguousCommit);
            assert!(
                start.elapsed() < Duration::from_secs(2),
                "timeout should trigger promptly per SO_RCVTIMEO"
            );
            drop(server_fd);
        }

        // 2. `NFT_MSG_GETGEN` fence returning `NLMSG_ERROR(err != 0)` terminates without hanging:
        //    - without preceding batch error -> AmbiguousCommit
        //    - with preceding inner batch error -> preserves inner Kernel error
        for has_inner_err in [false, true] {
            let (client_fd, server_fd) = rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let backend = NetlinkNftBackend {
                sock: Mutex::new(Some(NlSock::new(client_fd, test_port(TEST_PORT_ID)))),
                use_genid_guard: false,
                max_genid_retries: 0,
                max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
                netns: test_pin(),
            };
            let server = std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                let b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
                let inner_seq = b.get(1).expect("inner").seq;
                let g = recv_datagram_headers(&server_fd, &mut buf).expect("getgen");
                let g_seq = g.first().expect("g hdr").seq;
                if has_inner_err {
                    let inner_err = build_nlmsg_err_with_pid(inner_seq, 0, -ERRNO_ENOENT);
                    kernel_send(&server_fd, &inner_err, SendFlags::empty())
                        .expect("send inner err");
                }
                let fence_err = build_nlmsg_err_with_pid(g_seq, 0, -ERRNO_EINVAL);
                kernel_send(&server_fd, &fence_err, SendFlags::empty()).expect("send fence err");
            });

            let err = backend
                .apply_transaction(&simple_table_txn("rk_fence_err"))
                .expect_err("fence error must fail");
            server.join().expect("server thread");
            if has_inner_err {
                assert_eq!(
                    err.kind(),
                    NftErrorKind::Kernel {
                        errno: ERRNO_ENOENT
                    }
                );
            } else {
                assert_eq!(err.kind(), NftErrorKind::AmbiguousCommit);
            }
        }
    }

    // ---- Astra R2: GETGEN fence send / receive hardening -------------------

    fn r2_backend(local_pid: u32, guard: bool, retries: usize) -> (NetlinkNftBackend, OwnedFd) {
        let (client_fd, server_fd) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        sockopt::set_socket_timeout(&server_fd, Timeout::Recv, Some(Duration::from_secs(5)))
            .expect("server recv timeout");
        let backend = NetlinkNftBackend {
            sock: Mutex::new(Some(NlSock::new(client_fd, test_port(local_pid)))),
            use_genid_guard: guard,
            max_genid_retries: retries,
            max_datagram_bytes: AtomicUsize::new(DEFAULT_MAX_NETLINK_DATAGRAM_BYTES),
            netns: test_pin(),
        };
        (backend, server_fd)
    }

    /// Asserts, directly on the backend's reused fd, that ZERO frames remain
    /// queued (`MSG_PEEK | MSG_DONTWAIT` -> `EAGAIN`).
    fn assert_recv_queue_empty(backend: &NetlinkNftBackend) {
        let slot = backend.sock.lock().unwrap_or_else(PoisonError::into_inner);
        let sock = slot
            .as_ref()
            .expect("socket must stay live (drained), not retired");
        let mut probe = [0u8; 64];
        let peek = rustix::net::recv(sock, &mut probe, RecvFlags::PEEK | RecvFlags::DONTWAIT)
            .map(|(_, full)| full);
        // `EAGAIN`: nothing queued. `Ok(0)`: EOF from a mock peer that already
        // hung up, which `SOCK_SEQPACKET` reports only once the queue is empty.
        assert!(
            matches!(peek, Err(rustix::io::Errno::AGAIN) | Ok(0)),
            "stale frames remain queued on the reused netlink fd: {peek:?}"
        );
    }

    /// Item 1 (R2 P1-1): once the batch `send()` succeeded, a fence `send()`
    /// failing with `EACCES` / `EPERM` is `AmbiguousCommit` (never a permanent
    /// `Kernel { EACCES | EPERM }`) unless a correlated batch error already
    /// queued proves the batch failed; the queue is left empty either way.
    #[test]
    fn r2_p1_1_fence_send_eacces_eperm_is_ambiguous_unless_batch_error_observed() {
        for (fence_errno, batch_err) in [
            (rustix::io::Errno::ACCESS, false),
            (rustix::io::Errno::PERM, false),
            (rustix::io::Errno::ACCESS, true),
            (rustix::io::Errno::PERM, true),
        ] {
            let port_id = 3131u32;
            let (backend, server_fd) = r2_backend(port_id, false, 0);
            let (queued_tx, queued_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                let b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
                let inner_seq = b.get(1).expect("inner op").seq;
                if batch_err {
                    let err = build_nlmsg_err_with_pid(inner_seq, port_id, -ERRNO_ENOENT);
                    rustix::net::send(&server_fd, &err, SendFlags::empty()).expect("send err");
                }
                queued_tx.send(()).expect("signal queued");
                // The failed fence `send()` never reaches the kernel.
                sockopt::set_socket_timeout(
                    &server_fd,
                    Timeout::Recv,
                    Some(Duration::from_millis(100)),
                )
                .expect("short timeout");
                // Hand the fd back: a peer hang-up (EOF) would retire the socket.
                (
                    recv_datagram_headers(&server_fd, &mut buf).is_none(),
                    server_fd,
                )
            });
            io_fault::install(move |site| match site {
                io_fault::IoSite::Send(ctx) if ctx == FENCE_SEND_CTX => {
                    queued_rx.recv().expect("batch replies queued");
                    Some(fence_errno)
                }
                _ => None,
            });
            let res = backend.apply_transaction(&simple_table_txn("rk_fence_eacces"));
            io_fault::clear();
            let err = res.expect_err("failed fence send must not report success");
            let (fence_not_sent, _server_fd) = server.join().expect("server");
            assert!(fence_not_sent, "fence datagram was sent");
            if batch_err {
                assert_eq!(
                    err.kind(),
                    NftErrorKind::Kernel {
                        errno: ERRNO_ENOENT
                    },
                    "correlated batch error proves the batch failed"
                );
            } else {
                assert_eq!(
                    err.kind(),
                    NftErrorKind::AmbiguousCommit,
                    "fence {fence_errno:?} must stay ambiguous, got {err}"
                );
                assert!(!err.is_permanent());
            }
            assert_recv_queue_empty(&backend);
        }
    }

    /// Forwards to [`NetlinkNftBackend`] without opening a live conntrack socket.
    struct NoConntrack(NetlinkNftBackend);

    impl NftBackend for NoConntrack {
        fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
            self.0.apply_transaction(txn)
        }
        fn get_genid(&self) -> Result<u32, NftError> {
            self.0.get_genid()
        }
        fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
            self.0.list_table_objects(table)
        }
        fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
            self.0.probe_table_owner(table)
        }
        fn apply_transaction_at_genid(
            &self,
            txn: &NftTransaction,
            genid: u32,
        ) -> Result<CommitStats, NftError> {
            self.0.apply_transaction_at_genid(txn, genid)
        }
        fn max_datagram_bytes(&self) -> usize {
            self.0.max_datagram_bytes()
        }
    }

    /// Item 1 (R2 P1-1), end to end: the applier's exclusive table create hits
    /// a fence-send `EACCES` on the PRODUCTION netlink backend. The commit is
    /// ambiguous, so the applier probes ownership (`NFT_MSG_GETTABLE`), finds
    /// its own marker on the table the batch created, and records `Owned` —
    /// never `NotOwned` (which would forget a table it created).
    #[test]
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn r2_p1_1_applier_fence_send_eacces_on_exclusive_create_probes_ownership() {
        use crate::applier::{ProxyNftApplier, TableOwnershipState};
        use crate::transaction::RUSTKUBE_TABLE;
        use crate::wire::NFT_MSG_GETTABLE;

        let (mut backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        *backend.max_datagram_bytes.get_mut() = 64 * 1024;
        let mut applier = ProxyNftApplier::new(NoConntrack(backend))
            .expect("applier")
            .with_node_port_addr_discoverer(|_| Ok(Vec::new()));
        let marker = applier.owner_marker().to_vec();

        let server = std::thread::spawn(move || {
            let mut created = false;
            let mut gettable_dumps = 0usize;
            let mut buf = vec![0u8; 1 << 20];
            while let Ok((n, _)) = rustix::net::recv(&server_fd, &mut buf, RecvFlags::empty()) {
                if n == 0 {
                    break;
                }
                let hdrs = decode_batch_headers(buf.get(..n).unwrap_or(&[])).expect("framing");
                let first = *hdrs.first().expect("first header");
                let mut reply = Vec::new();
                if first.msg_type == NFNL_MSG_BATCH_BEGIN {
                    // Kernel commits the batch (no reply on < 6.10).
                    created |= hdrs
                        .iter()
                        .any(|h| h.msg_type == nft_msg_type(NFT_MSG_NEWTABLE));
                } else if first.msg_type == nft_msg_type(NFT_MSG_GETGEN) {
                    reply = build_newgen_with_pid(first.seq, 0, 7);
                } else {
                    if first.msg_type == nft_msg_type(NFT_MSG_GETTABLE) {
                        gettable_dumps += 1;
                        if created {
                            let s = push_nlmsghdr(
                                &mut reply,
                                nft_msg_type(NFT_MSG_NEWTABLE),
                                0,
                                first.seq,
                            );
                            push_nfgenmsg(&mut reply, NFPROTO_INET, 0);
                            push_nla_str(&mut reply, 1, RUSTKUBE_TABLE).expect("name");
                            push_nla(&mut reply, NFTA_TABLE_USERDATA, &marker).expect("udata");
                            finalize_nlmsg_at(&mut reply, s).expect("fin");
                        }
                    }
                    // GETTABLE / GETCHAIN / GETSET dumps end with `NLMSG_DONE`.
                    let s = push_nlmsghdr(&mut reply, NLMSG_DONE, 0, first.seq);
                    reply.extend_from_slice(&0i32.to_ne_bytes());
                    finalize_nlmsg_at(&mut reply, s).expect("done");
                }
                if !reply.is_empty() {
                    kernel_send(&server_fd, &reply, SendFlags::empty()).expect("reply");
                }
            }
            (created, gettable_dumps)
        });

        let mut fired = false;
        io_fault::install(move |site| match site {
            io_fault::IoSite::Send(ctx) if ctx == FENCE_SEND_CTX && !fired => {
                fired = true;
                Some(rustix::io::Errno::ACCESS)
            }
            _ => None,
        });
        let res = applier.bootstrap();
        io_fault::clear();
        let err = res.expect_err("ambiguous exclusive create fails the sync");
        assert!(
            err.is_ambiguous_commit(),
            "expected AmbiguousCommit, got {err}"
        );
        assert_eq!(
            applier.table_ownership(),
            TableOwnershipState::Owned,
            "ambiguous exclusive create must be resolved by the ownership probe"
        );
        drop(applier);
        let (created, gettable_dumps) = server.join().expect("server");
        assert!(created, "exclusive create batch reached the kernel");
        assert!(
            gettable_dumps >= 2,
            "pre-create probe + post-ambiguity ownership probe, got {gettable_dumps}"
        );
    }

    /// Item 2a (R2 P1-2): a matching `-ERESTART` followed by a fence timeout
    /// keeps the batch error: the generation-conflict retry still runs (and,
    /// without retries left, `ERESTART` itself is returned — never a bare
    /// `AmbiguousCommit`).
    #[test]
    fn r2_p1_2_erestart_then_fence_timeout_preserves_first_err_and_retries() {
        for retries in [0usize, 1] {
            let port_id = 8585u32;
            let (backend, server_fd) = r2_backend(port_id, true, retries);
            {
                let slot = backend.sock.lock().unwrap_or_else(PoisonError::into_inner);
                sockopt::set_socket_timeout(
                    slot.as_ref().expect("live socket"),
                    Timeout::Recv,
                    Some(Duration::from_millis(150)),
                )
                .expect("short client timeout");
            }
            let server = std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                for attempt in 0..=retries {
                    let pre = recv_datagram_headers(&server_fd, &mut buf).expect("pre getgen");
                    let pre_seq = pre.first().expect("pre hdr").seq;
                    let genid = 100 + u32::try_from(attempt).unwrap_or(0);
                    let gen_reply = build_newgen_with_pid(pre_seq, port_id, genid);
                    rustix::net::send(&server_fd, &gen_reply, SendFlags::empty())
                        .expect("pre newgen");
                    let b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
                    let begin = b.first().expect("begin").seq;
                    let fence = recv_datagram_headers(&server_fd, &mut buf).expect("fence");
                    let fence_seq = fence.first().expect("fence hdr").seq;
                    if attempt == 0 {
                        // Generation moved: `ERESTART`, then the fence reply never
                        // arrives (the client times out).
                        let restart = build_nlmsg_err_with_pid(begin, port_id, -ERRNO_ERESTART);
                        rustix::net::send(&server_fd, &restart, SendFlags::empty())
                            .expect("erestart");
                    } else {
                        let ok = build_newgen_with_pid(fence_seq, port_id, genid + 1);
                        rustix::net::send(&server_fd, &ok, SendFlags::empty()).expect("newgen");
                    }
                }
                // Hand the fd back: the client must time out, not see EOF.
                server_fd
            });
            let res = backend.apply_transaction(&simple_table_txn("rk_restart_timeout"));
            let _server_fd = server.join().expect("server");
            if retries == 0 {
                let err = res.expect_err("no retries left");
                assert_eq!(
                    err.kind(),
                    NftErrorKind::Kernel {
                        errno: ERRNO_ERESTART
                    },
                    "observed ERESTART must survive the fence timeout, got {err}"
                );
                assert!(err.is_genid_conflict());
            } else {
                let stats = res.expect("ERESTART + timeout retries and commits");
                assert_eq!(stats.retries, 1);
            }
            assert_recv_queue_empty(&backend);
        }
    }

    /// Item 2b (R2 P1-2): a batch-reply `recv` failing with `ENOBUFS` (or a
    /// timeout) while replies are still queued drains the queue before the
    /// socket is reused — verified directly on the fd — keeps any correlated
    /// batch error, and the next request on the same socket succeeds.
    #[test]
    fn r2_p1_2_enobufs_or_timeout_exit_drains_queue_and_keeps_batch_error() {
        for (recv_errno, batch_err) in [
            (rustix::io::Errno::NOBUFS, false),
            (rustix::io::Errno::NOBUFS, true),
            (rustix::io::Errno::AGAIN, false),
            (rustix::io::Errno::AGAIN, true),
        ] {
            let port_id = 4545u32;
            let (backend, server_fd) = r2_backend(port_id, false, 0);
            let (queued_tx, queued_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                let b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
                let begin = b.first().expect("begin").seq;
                let inner_seq = b.get(1).expect("inner").seq;
                let fence = recv_datagram_headers(&server_fd, &mut buf).expect("fence");
                let fence_seq = fence.first().expect("fence hdr").seq;
                let mut frames = vec![
                    // Stale, uncorrelated reply ahead of this batch's replies.
                    build_nlmsg_err_with_pid(begin.wrapping_sub(50), port_id, -ERRNO_EEXIST),
                ];
                if batch_err {
                    frames.push(build_nlmsg_err_with_pid(inner_seq, port_id, -ERRNO_ENOENT));
                }
                frames.push(build_newgen_with_pid(fence_seq, port_id, 60));
                for f in &frames {
                    rustix::net::send(&server_fd, f, SendFlags::empty()).expect("queue reply");
                }
                queued_tx.send(()).expect("signal queued");
                // Follow-up `get_genid()` on the SAME socket.
                let g = recv_datagram_headers(&server_fd, &mut buf).expect("standalone getgen");
                let g_seq = g.first().expect("g hdr").seq;
                let reply = build_newgen_with_pid(g_seq, port_id, 61);
                rustix::net::send(&server_fd, &reply, SendFlags::empty()).expect("newgen");
            });
            let mut fired = false;
            io_fault::install(move |site| match site {
                io_fault::IoSite::Recv(ctx) if ctx == BATCH_RECV_CTX && !fired => {
                    fired = true;
                    queued_rx.recv().expect("replies queued");
                    Some(recv_errno)
                }
                _ => None,
            });
            let res = backend.apply_transaction(&simple_table_txn("rk_enobufs"));
            io_fault::clear();
            let err = res.expect_err("overrun/timeout cannot prove success");
            if batch_err {
                assert_eq!(
                    err.kind(),
                    NftErrorKind::Kernel {
                        errno: ERRNO_ENOENT
                    },
                    "{recv_errno:?}: drained correlated batch error must win, got {err}"
                );
            } else {
                assert_eq!(err.kind(), NftErrorKind::AmbiguousCommit, "{recv_errno:?}");
            }
            // Zero stale frames remain on the reused fd ...
            assert_recv_queue_empty(&backend);
            // ... so the next request on the same socket gets its own reply.
            assert_eq!(backend.get_genid().expect("get_genid after drain"), 61);
            server.join().expect("server");
        }
    }

    /// Item 3 (wire case A): a zero-errno `NLMSG_ERROR` for `gen_seq` arriving
    /// before the batch error and `NFT_MSG_NEWGEN` must NOT complete the commit.
    #[test]
    fn r2_wire_a_zero_errno_ack_for_gen_seq_does_not_complete_fence() {
        let port_id = 2626u32;
        let (backend, server_fd) = r2_backend(port_id, false, 0);
        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
            let inner_seq = b.get(1).expect("inner").seq;
            let fence = recv_datagram_headers(&server_fd, &mut buf).expect("fence");
            let fence_seq = fence.first().expect("fence hdr").seq;
            for f in [
                build_nlmsg_err_with_pid(fence_seq, port_id, 0),
                build_nlmsg_err_with_pid(inner_seq, port_id, -ERRNO_ENOENT),
                build_newgen_with_pid(fence_seq, port_id, 9),
            ] {
                rustix::net::send(&server_fd, &f, SendFlags::empty()).expect("reply");
            }
        });
        let err = backend
            .apply_transaction(&simple_table_txn("rk_zero_ack"))
            .expect_err("zero ACK for gen_seq must not confirm the commit");
        server.join().expect("server");
        assert_eq!(
            err.kind(),
            NftErrorKind::Kernel {
                errno: ERRNO_ENOENT
            }
        );
        assert_recv_queue_empty(&backend);
    }

    /// Item 4 (wire case B): without `NETLINK_CAP_ACK` the kernel echoes the
    /// whole failed request; an `NLMSG_ERROR` larger than the initial 64 KiB
    /// receive buffer (and far above the old 32 KiB one) is received whole and
    /// still yields the labelled batch error, not a truncated-frame
    /// `AmbiguousCommit`.
    #[test]
    fn r2_wire_b_oversized_nlmsg_error_echo_is_received_whole() {
        const ECHO_BYTES: usize = 80 * 1024;
        let port_id = 6464u32;
        let (backend, server_fd) = r2_backend(port_id, false, 0);
        let pid_bytes = port_id.to_ne_bytes();
        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
            let inner_seq = b.get(1).expect("inner").seq;
            let fence = recv_datagram_headers(&server_fd, &mut buf).expect("fence");
            let fence_seq = fence.first().expect("fence hdr").seq;
            let mut big = Vec::with_capacity(NLMSG_HDRLEN + 4 + ECHO_BYTES);
            let s = push_nlmsghdr(&mut big, NLMSG_ERROR, 0, inner_seq);
            big.extend_from_slice(&(-ERRNO_EINVAL).to_ne_bytes());
            // Echoed (failed) request: header + large element-list payload.
            big.resize(NLMSG_HDRLEN + 4 + ECHO_BYTES, 0xab);
            finalize_nlmsg_at(&mut big, s).expect("finalize big error");
            // `nlmsg_pid` = this socket's port ID (correlated, not filtered out).
            big.get_mut(s + 12..s + 16)
                .expect("nlmsg_pid")
                .copy_from_slice(&pid_bytes);
            rustix::net::send(&server_fd, &big, SendFlags::empty()).expect("send big error");
            let ng = build_newgen_with_pid(fence_seq, port_id, 5);
            rustix::net::send(&server_fd, &ng, SendFlags::empty()).expect("send newgen");
        });
        let err = backend
            .apply_transaction(&simple_table_txn("rk_big_echo"))
            .expect_err("batch error must surface");
        server.join().expect("server");
        assert_eq!(
            err.kind(),
            NftErrorKind::Kernel {
                errno: ERRNO_EINVAL
            },
            "large NLMSG_ERROR must not be truncated into AmbiguousCommit: {err}"
        );
        assert!(
            err.context().contains("NEWTABLE rk_big_echo"),
            "{}",
            err.context()
        );
        assert_recv_queue_empty(&backend);
    }

    // ---- Astra R3: over-cap drain, socket retirement, dump / GETGEN cleanup ----

    /// Builds a correlated `NLMSG_ERROR` of `total` bytes (a large echoed request).
    fn build_big_nlmsg_err(seq: u32, pid: u32, errno: i32, total: usize) -> Vec<u8> {
        let mut big = Vec::with_capacity(total);
        let s = push_nlmsghdr(&mut big, NLMSG_ERROR, 0, seq);
        big.extend_from_slice(&errno.to_ne_bytes());
        big.resize(total, 0xab);
        finalize_nlmsg_at(&mut big, s).expect("finalize big error");
        big.get_mut(s + 12..s + 16)
            .expect("nlmsg_pid")
            .copy_from_slice(&pid.to_ne_bytes());
        big
    }

    /// Item 1 (R3 P1), unit level: an over-cap datagram is DEQUEUED by
    /// `recv_whole_datagram` (`EMSGSIZE`), never left at the head of the
    /// queue, so the next read returns the datagram queued behind it.
    #[test]
    fn r3_p1_recv_whole_datagram_consumes_over_cap_datagram() {
        const CAP: usize = 16 * 1024;
        let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        let big = build_big_nlmsg_err(1, 0, -ERRNO_EINVAL, 2 * CAP);
        let small = build_newgen_with_pid(2, 0, 9);
        rustix::net::send(&server_fd, &big, SendFlags::empty()).expect("send big");
        rustix::net::send(&server_fd, &small, SendFlags::empty()).expect("send small");
        io_fault::set_reply_cap(Some(CAP));
        let slot = backend.sock.lock().unwrap_or_else(PoisonError::into_inner);
        let sock = slot.as_ref().expect("live socket");
        let mut buf = vec![0u8; 4096];
        let first = NetlinkNftBackend::recv_whole_datagram(sock, &mut buf, RecvFlags::DONTWAIT);
        let second = NetlinkNftBackend::recv_whole_datagram(sock, &mut buf, RecvFlags::DONTWAIT);
        let third = NetlinkNftBackend::recv_whole_datagram(sock, &mut buf, RecvFlags::DONTWAIT);
        io_fault::clear();
        assert_eq!(first, Err(rustix::io::Errno::MSGSIZE));
        assert!(buf.len() <= CAP, "never buffers an over-cap datagram");
        assert_eq!(second, Ok(small.len()), "datagram behind the over-cap one");
        assert_eq!(buf.get(..small.len()), Some(small.as_slice()));
        assert_eq!(third, Err(rustix::io::Errno::AGAIN), "queue empty");
        drop(slot);
        drop(server_fd);
    }

    /// Item 1 (R3 P1): an over-cap batch reply followed by a correlated
    /// `-ERESTART` (and the fence `NEWGEN`): the over-cap datagram is consumed,
    /// the drain keeps harvesting, the queued `ERESTART` is returned (no
    /// retries left) or retried cleanly, and the reused queue is empty.
    #[test]
    fn r3_p1_over_cap_reply_then_erestart_is_drained_and_retried() {
        const ECHO_BYTES: usize = 80 * 1024;
        for retries in [0usize, 1] {
            let port_id = 5151u32;
            let (backend, server_fd) = r2_backend(port_id, true, retries);
            let (queued_tx, queued_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                for attempt in 0..=retries {
                    let pre = recv_datagram_headers(&server_fd, &mut buf).expect("pre getgen");
                    let genid = 300 + u32::try_from(attempt).unwrap_or(0);
                    let pre_reply =
                        build_newgen_with_pid(pre.first().expect("pre").seq, port_id, genid);
                    rustix::net::send(&server_fd, &pre_reply, SendFlags::empty())
                        .expect("pre newgen");
                    let b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
                    let begin = b.first().expect("begin").seq;
                    let inner = b.get(1).expect("inner").seq;
                    let fence = recv_datagram_headers(&server_fd, &mut buf).expect("fence");
                    let fence_seq = fence.first().expect("fence hdr").seq;
                    let mut frames = Vec::new();
                    if attempt == 0 {
                        frames.push(build_big_nlmsg_err(
                            inner,
                            port_id,
                            -ERRNO_EINVAL,
                            ECHO_BYTES,
                        ));
                        frames.push(build_nlmsg_err_with_pid(begin, port_id, -ERRNO_ERESTART));
                    }
                    frames.push(build_newgen_with_pid(fence_seq, port_id, genid + 1));
                    for f in &frames {
                        rustix::net::send(&server_fd, f, SendFlags::empty()).expect("reply");
                    }
                    if attempt == 0 {
                        queued_tx.send(()).expect("signal queued");
                    }
                }
                server_fd
            });
            // Cap = the 64 KiB initial batch buffer, so the 80 KiB reply is over cap.
            io_fault::set_reply_cap(Some(BATCH_REPLY_RECV_BUF_BYTES));
            let mut gated = false;
            io_fault::install(move |site| match site {
                io_fault::IoSite::Recv(ctx) if ctx == BATCH_RECV_CTX && !gated => {
                    gated = true;
                    queued_rx.recv().expect("replies queued");
                    None
                }
                _ => None,
            });
            let res = backend.apply_transaction(&simple_table_txn("rk_over_cap"));
            io_fault::clear();
            let _server_fd = server.join().expect("server");
            if retries == 0 {
                let err = res.expect_err("no retries left");
                assert_eq!(
                    err.kind(),
                    NftErrorKind::Kernel {
                        errno: ERRNO_ERESTART
                    },
                    "ERESTART queued behind the over-cap reply must be harvested, got {err}"
                );
                assert!(err.is_genid_conflict());
            } else {
                let stats = res.expect("over-cap + ERESTART retries and commits");
                assert_eq!(stats.retries, 1);
            }
            assert_recv_queue_empty(&backend);
        }
    }

    /// Item 1 (R3 P1): when the drain cannot verify an empty queue (hard
    /// `recv` error), the socket is retired — closed, never reused — and the
    /// next call reopens a fresh socket (failing cleanly while it cannot).
    #[test]
    fn r3_p1_undrainable_queue_retires_socket_and_next_call_reopens() {
        let port_id = 7272u32;
        let (backend, server_fd) = r2_backend(port_id, false, 0);
        let (queued_tx, queued_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let _b = recv_datagram_headers(&server_fd, &mut buf).expect("batch");
            let fence = recv_datagram_headers(&server_fd, &mut buf).expect("fence");
            let fence_seq = fence.first().expect("fence hdr").seq;
            let ng = build_newgen_with_pid(fence_seq, port_id, 5);
            rustix::net::send(&server_fd, &ng, SendFlags::empty()).expect("newgen");
            queued_tx.send(()).expect("signal queued");
            // The retired client fd is CLOSED: EOF, never another request.
            recv_datagram_headers(&server_fd, &mut buf).is_none()
        });
        io_fault::install(move |site| match site {
            io_fault::IoSite::Recv(ctx) if ctx == BATCH_RECV_CTX => {
                queued_rx.recv().expect("replies queued");
                Some(rustix::io::Errno::NOBUFS)
            }
            io_fault::IoSite::Drain => Some(rustix::io::Errno::IO),
            _ => None,
        });
        let res = backend.apply_transaction(&simple_table_txn("rk_retire"));
        io_fault::clear();
        let err = res.expect_err("undrainable overrun cannot prove success");
        assert_eq!(err.kind(), NftErrorKind::AmbiguousCommit);
        assert!(err.detail().contains("retired"), "{err}");
        assert!(
            backend
                .sock
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none(),
            "undrained socket must be retired"
        );
        assert!(server.join().expect("server"), "retired fd was reused");

        // No fresh socket available: fail cleanly, stay retired.
        let err = backend.get_genid().expect_err("reopen refused");
        assert_eq!(err.kind(), NftErrorKind::Io);
        assert!(err.context().contains("reopen"), "{err}");

        // A fresh socket (new port ID) serves the next call.
        let new_pid = 7373u32;
        let (client2, server2) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        let mut fresh = Some(client2);
        io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(new_pid))));
        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let g = recv_datagram_headers(&server2, &mut buf).expect("getgen on fresh socket");
            let reply = build_newgen_with_pid(g.first().expect("g").seq, new_pid, 77);
            rustix::net::send(&server2, &reply, SendFlags::empty()).expect("newgen");
            server2
        });
        let genid = backend.get_genid();
        io_fault::clear();
        let _server2 = server.join().expect("server 2");
        assert_eq!(genid.expect("reopened socket serves get_genid"), 77);
        assert_recv_queue_empty(&backend);
    }

    /// Item 2 (R3 P2): `NLM_F_DUMP_INTR` on a dump DATA frame (`EAGAIN`)
    /// drains the rest of the interrupted multipart dump before returning or
    /// retrying, so the next dump / `get_genid` on the same socket never sees
    /// its leftovers; a malformed `GETGEN` reply drains likewise.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p2_dump_intr_and_getgen_decode_error_drain_before_next_call() {
        use crate::wire::NLM_F_DUMP_INTR;

        fn gate_once(ctx_want: &'static str, rx: std::sync::mpsc::Receiver<()>) {
            let mut gated = false;
            io_fault::install(move |site| match site {
                io_fault::IoSite::Recv(ctx) if ctx == ctx_want && !gated => {
                    gated = true;
                    rx.recv().expect("replies queued");
                    None
                }
                _ => None,
            });
        }
        fn newchain(seq: u32, flags: u16, name: &str) -> Vec<u8> {
            let mut out = Vec::new();
            let s = push_nlmsghdr(&mut out, nft_msg_type(NFT_MSG_NEWCHAIN), flags, seq);
            push_nfgenmsg(&mut out, NFPROTO_INET, 0);
            push_nla_str(&mut out, 1, "rustkube_proxy").expect("tbl");
            push_nla_str(&mut out, 3, name).expect("name");
            finalize_nlmsg_at(&mut out, s).expect("fin");
            out
        }
        fn newtable(seq: u32, flags: u16) -> Vec<u8> {
            let mut out = Vec::new();
            let s = push_nlmsghdr(&mut out, nft_msg_type(NFT_MSG_NEWTABLE), flags, seq);
            push_nfgenmsg(&mut out, NFPROTO_INET, 0);
            push_nla_str(&mut out, 1, "rustkube_proxy").expect("name");
            push_nla(&mut out, NFTA_TABLE_USERDATA, b"mk").expect("udata");
            finalize_nlmsg_at(&mut out, s).expect("fin");
            out
        }
        fn done(seq: u32) -> Vec<u8> {
            let mut out = Vec::new();
            let s = push_nlmsghdr(&mut out, NLMSG_DONE, 0, seq);
            out.extend_from_slice(&0i32.to_ne_bytes());
            finalize_nlmsg_at(&mut out, s).expect("done");
            out
        }
        fn req_seq(fd: &OwnedFd) -> u32 {
            let mut buf = vec![0u8; 4096];
            recv_datagram_headers(fd, &mut buf)
                .expect("request")
                .first()
                .expect("hdr")
                .seq
        }
        fn send_all(fd: &OwnedFd, frames: &[Vec<u8>]) {
            for f in frames {
                kernel_send(fd, f, SendFlags::empty()).expect("reply");
            }
        }

        // 1. GETCHAIN: INTR on the first data frame, rest of the dump still
        //    queued; no retries left -> `EAGAIN`, queue empty, and a clean
        //    `get_genid` follows on the same socket.
        {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
            let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let seq = req_seq(&server_fd);
                send_all(
                    &server_fd,
                    &[
                        newchain(seq, NLM_F_DUMP_INTR, "c0"),
                        newchain(seq, NLM_F_DUMP_INTR, "c1"),
                        done(seq),
                    ],
                );
                tx.send(()).expect("signal");
                let g = req_seq(&server_fd);
                send_all(&server_fd, &[build_newgen_with_pid(g, 0, 42)]);
                server_fd
            });
            gate_once("NFT_MSG_GETCHAIN recv", rx);
            let res = backend.list_table_objects("rustkube_proxy");
            io_fault::clear();
            let err = res.expect_err("interrupted dump without retries");
            assert_eq!(
                err.kind(),
                NftErrorKind::Kernel {
                    errno: ERRNO_EAGAIN
                }
            );
            assert_recv_queue_empty(&backend);
            assert_eq!(backend.get_genid().expect("clean get_genid"), 42);
            let _server_fd = server.join().expect("server");
        }

        // 2. GETTABLE: INTR, then the retried dump on the same socket parses
        //    only its own complete reply.
        {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 1);
            let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let seq = req_seq(&server_fd);
                send_all(
                    &server_fd,
                    &[newtable(seq, NLM_F_DUMP_INTR), newtable(seq, 0), done(seq)],
                );
                tx.send(()).expect("signal");
                let seq2 = req_seq(&server_fd);
                assert_ne!(seq2, seq);
                send_all(&server_fd, &[newtable(seq2, 0), done(seq2)]);
                server_fd
            });
            gate_once("NFT_MSG_GETTABLE recv", rx);
            let res = backend.probe_table_owner("rustkube_proxy");
            io_fault::clear();
            let _server_fd = server.join().expect("server");
            assert_eq!(
                res.expect("retried dump succeeds"),
                TableOwnerProbe::Present {
                    userdata: Some(b"mk".to_vec())
                }
            );
            assert_recv_queue_empty(&backend);
        }

        // 3. Standalone GETGEN: a malformed reply (decode error) drains the
        //    stale frame queued behind it before returning.
        {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
            let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let seq = req_seq(&server_fd);
                let mut bad = build_newgen_with_pid(seq, 0, 1);
                // `nlmsg_len` claims more bytes than the datagram carries.
                bad.get_mut(..4)
                    .expect("len")
                    .copy_from_slice(&512u32.to_ne_bytes());
                send_all(&server_fd, &[bad, build_newgen_with_pid(seq, 0, 2)]);
                tx.send(()).expect("signal");
                let g = req_seq(&server_fd);
                send_all(&server_fd, &[build_newgen_with_pid(g, 0, 43)]);
                server_fd
            });
            gate_once("NFT_MSG_GETGEN recv", rx);
            let res = backend.get_genid();
            io_fault::clear();
            let err = res.expect_err("malformed GETGEN reply");
            assert_eq!(err.kind(), NftErrorKind::Protocol);
            assert_recv_queue_empty(&backend);
            assert_eq!(backend.get_genid().expect("clean get_genid"), 43);
            let _server_fd = server.join().expect("server");
        }
    }

    // ---- Astra R3 -> R4: retired-socket ENOENT, dump terminator, netns, SO_SNDBUF ----

    fn r4_done(seq: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let s = push_nlmsghdr(&mut out, NLMSG_DONE, 0, seq);
        out.extend_from_slice(&0i32.to_ne_bytes());
        finalize_nlmsg_at(&mut out, s).expect("done");
        out
    }

    fn r4_newchain(seq: u32, flags: u16, name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let s = push_nlmsghdr(&mut out, nft_msg_type(NFT_MSG_NEWCHAIN), flags, seq);
        push_nfgenmsg(&mut out, NFPROTO_INET, 0);
        push_nla_str(&mut out, 1, "rustkube_proxy").expect("tbl");
        push_nla_str(&mut out, 3, name).expect("name");
        finalize_nlmsg_at(&mut out, s).expect("fin");
        out
    }

    /// Reads one request; returns its first frame's `nlmsg_seq`.
    fn r4_req_seq(fd: &OwnedFd) -> u32 {
        let mut buf = vec![0u8; 4096];
        recv_datagram_headers(fd, &mut buf)
            .expect("request")
            .first()
            .expect("hdr")
            .seq
    }

    /// After the client side was closed: `None` (EOF / no request), else the
    /// first frame's `nlmsg_type` of a request that should never have come.
    fn r4_next_request_type(fd: &OwnedFd) -> Option<u16> {
        let mut buf = vec![0u8; 4096];
        recv_datagram_headers(fd, &mut buf).map(|h| h.first().map_or(0, |f| f.msg_type))
    }

    fn r4_send(fd: &OwnedFd, frame: &[u8]) {
        kernel_send(fd, frame, SendFlags::empty()).expect("reply");
    }

    fn r4_is_retired(backend: &NetlinkNftBackend) -> bool {
        backend
            .sock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }

    fn r4_socketpair() -> (OwnedFd, OwnedFd) {
        let (client, server) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        sockopt::set_socket_timeout(&server, Timeout::Recv, Some(Duration::from_secs(5)))
            .expect("server recv timeout");
        (client, server)
    }

    /// R4 P1-1: GETCHAIN `ENOENT` (or GETSET `ENOENT`) whose recovery drain
    /// fails retires the socket; the `ENOENT` is then an `Err` (never an
    /// empty inventory) and NO further request (GETSET) is sent on the
    /// retired descriptor, which is closed.
    #[test]
    fn r4_p1_1_enoent_with_failed_drain_is_error_and_sends_nothing_more() {
        for getset_fails in [false, true] {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 1);
            let server = std::thread::spawn(move || {
                let chain_seq = r4_req_seq(&server_fd);
                if getset_fails {
                    r4_send(&server_fd, &r4_done(chain_seq));
                    let set_seq = r4_req_seq(&server_fd);
                    r4_send(
                        &server_fd,
                        &build_nlmsg_err_with_pid(set_seq, 0, -ERRNO_ENOENT),
                    );
                } else {
                    r4_send(
                        &server_fd,
                        &build_nlmsg_err_with_pid(chain_seq, 0, -ERRNO_ENOENT),
                    );
                }
                // The retired fd is CLOSED: EOF, never another request.
                r4_next_request_type(&server_fd)
            });
            io_fault::install(|site| match site {
                io_fault::IoSite::Drain => Some(rustix::io::Errno::IO),
                _ => None,
            });
            let res = backend.list_table_objects("rustkube_proxy");
            io_fault::clear();
            let err = res.expect_err("ENOENT on a retired socket is never an empty inventory");
            assert_ne!(
                err.kind(),
                NftErrorKind::Kernel {
                    errno: ERRNO_ENOENT
                },
                "{err}"
            );
            assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
            assert!(err.detail().contains("retired"), "{err}");
            assert!(r4_is_retired(&backend), "undrained socket must be retired");
            let next = server.join().expect("server");
            assert_eq!(
                next, None,
                "peer received a request on the retired socket (getset_fails={getset_fails})"
            );
        }
    }

    /// R4 P1-1, defence in depth: `send_exact` refuses a retired socket.
    #[test]
    fn r4_p1_1_send_on_retired_socket_is_refused() {
        let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        let slot = backend.sock.lock().unwrap_or_else(PoisonError::into_inner);
        let sock = slot.as_ref().expect("live socket");
        sock.retire();
        let err = NetlinkNftBackend::send_exact(sock, b"x", "test send", false)
            .expect_err("retired socket");
        assert_eq!(err.kind(), NftErrorKind::Io);
        let err = NetlinkNftBackend::send_exact(sock, b"x", FENCE_SEND_CTX, true)
            .expect_err("retired socket");
        assert_eq!(err.kind(), NftErrorKind::AmbiguousCommit);
        let mut probe = [0u8; 8];
        assert_eq!(
            rustix::net::recv(&server_fd, &mut probe, RecvFlags::DONTWAIT).map(|(n, _)| n),
            Err(rustix::io::Errno::AGAIN),
            "nothing may reach the peer"
        );
        drop(slot);
    }

    /// R4 P1-2: a failed dump whose own `NLMSG_DONE` / `NLMSG_ERROR` was
    /// never observed (the kernel dump may still be running, `cb_running`)
    /// retires the socket even though the drain reached `EAGAIN`; when the
    /// terminator IS observed (in the failing datagram or while draining)
    /// the socket stays in service and is reused cleanly.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r4_p1_2_dump_failure_requires_terminator_or_retires() {
        use crate::wire::NLM_F_DUMP_INTR;

        // (a) `NLM_F_DUMP_INTR` data frame, no `NLMSG_DONE` before `EAGAIN`.
        {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 1);
            let server = std::thread::spawn(move || {
                let seq = r4_req_seq(&server_fd);
                r4_send(&server_fd, &r4_newchain(seq, NLM_F_DUMP_INTR, "c0"));
                r4_next_request_type(&server_fd)
            });
            let err = backend
                .list_table_objects("rustkube_proxy")
                .expect_err("interrupted dump");
            assert!(err.detail().contains("terminator"), "{err}");
            assert!(err.detail().contains("retired"), "{err}");
            assert!(r4_is_retired(&backend), "unterminated dump must retire");
            assert_eq!(
                server.join().expect("server"),
                None,
                "no retry / GETSET may be sent on the retired socket"
            );
        }

        // (b) `ENOBUFS` on the dump receive, peer never sends the terminator.
        {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
            let server = std::thread::spawn(move || {
                let _seq = r4_req_seq(&server_fd);
                r4_next_request_type(&server_fd)
            });
            io_fault::install(|site| match site {
                io_fault::IoSite::Recv("NFT_MSG_GETTABLE recv") => Some(rustix::io::Errno::NOBUFS),
                _ => None,
            });
            let res = backend.probe_table_owner("rustkube_proxy");
            io_fault::clear();
            let err = res.expect_err("ENOBUFS dump");
            assert!(err.detail().contains("terminator"), "{err}");
            assert!(r4_is_retired(&backend), "unterminated dump must retire");
            assert_eq!(server.join().expect("server"), None);
        }

        // (c) `ENOBUFS`, but the rest of the dump THROUGH `NLMSG_DONE` is
        //     queued: the drain observes it, the socket stays live and serves
        //     the next request.
        {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
            let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
            let server = std::thread::spawn(move || {
                let seq = r4_req_seq(&server_fd);
                r4_send(&server_fd, &r4_newchain(seq, 0, "c0"));
                r4_send(&server_fd, &r4_done(seq));
                tx.send(()).expect("signal");
                let g = r4_req_seq(&server_fd);
                r4_send(&server_fd, &build_newgen_with_pid(g, 0, 44));
                server_fd
            });
            let mut gated = false;
            io_fault::install(move |site| match site {
                io_fault::IoSite::Recv(ctx) if ctx == "NFT_MSG_GETCHAIN recv" && !gated => {
                    gated = true;
                    rx.recv().expect("dump queued");
                    Some(rustix::io::Errno::NOBUFS)
                }
                _ => None,
            });
            let res = backend.list_table_objects("rustkube_proxy");
            io_fault::clear();
            let err = res.expect_err("ENOBUFS dump");
            assert!(!err.detail().contains("retired"), "{err}");
            assert_recv_queue_empty(&backend);
            assert_eq!(backend.get_genid().expect("reused socket"), 44);
            let _server_fd = server.join().expect("server");
        }

        // (d) `NLM_F_DUMP_INTR` frame and `NLMSG_DONE` in ONE datagram: the
        //     parser stops at the first frame, the terminator scan still sees
        //     `NLMSG_DONE`, so the socket stays live.
        {
            let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
            let server = std::thread::spawn(move || {
                let seq = r4_req_seq(&server_fd);
                let mut dgram = r4_newchain(seq, NLM_F_DUMP_INTR, "c0");
                dgram.extend_from_slice(&r4_done(seq));
                r4_send(&server_fd, &dgram);
                let g = r4_req_seq(&server_fd);
                r4_send(&server_fd, &build_newgen_with_pid(g, 0, 45));
                server_fd
            });
            let err = backend
                .list_table_objects("rustkube_proxy")
                .expect_err("interrupted dump");
            assert_eq!(
                err.kind(),
                NftErrorKind::Kernel {
                    errno: ERRNO_EAGAIN
                }
            );
            assert_recv_queue_empty(&backend);
            assert_eq!(backend.get_genid().expect("reused socket"), 45);
            let _server_fd = server.join().expect("server");
        }
    }

    /// R4 P1-2, unit level: only the correlated `(pid, seq)` `NLMSG_DONE` or
    /// non-zero `NLMSG_ERROR` terminates a dump.
    #[test]
    fn r4_p1_2_dump_terminator_scan_is_correlated() {
        let done = r5_with_pid(r4_done(7), 98);
        assert!(dump_terminator_seen(&done, 7, 98));
        assert!(!dump_terminator_seen(&done, 8, 98), "other seq");
        assert!(!dump_terminator_seen(&done, 7, 99), "other port id");
        assert!(
            !dump_terminator_seen(&r4_done(7), 7, 98),
            "R6 P1-1: a port-0 frame is foreign to a live (non-zero) port"
        );
        assert!(dump_terminator_seen(
            &build_nlmsg_err_with_pid(7, 99, -ERRNO_ENOENT),
            7,
            99
        ));
        assert!(
            !dump_terminator_seen(&build_nlmsg_err_with_pid(7, 99, 0), 7, 99),
            "a zero-errno ACK does not end a dump"
        );
        assert!(!dump_terminator_seen(
            &r5_with_pid(r4_newchain(7, 0, "c"), 98),
            7,
            98
        ));
        let mut truncated = done.clone();
        truncated.truncate(NLMSG_HDRLEN - 1);
        assert!(!dump_terminator_seen(&truncated, 7, 98));
    }

    /// R4 P1-3: a retired socket reopened from a thread in ANOTHER network
    /// namespace (or with an unreadable identity) is closed unused, the call
    /// fails closed and the backend stays retired; the default conntrack
    /// cleaner is refused likewise. The original namespace reopens fine.
    #[test]
    fn r4_p1_3_reopen_in_other_netns_fails_closed_without_sending() {
        let original = test_netns();
        let other = NetnsId {
            dev: original.dev,
            ino: original.ino ^ 1,
        };
        let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        *backend.sock.lock().unwrap_or_else(PoisonError::into_inner) = None;
        drop(server_fd);

        for reported in [Some(other), None] {
            let (client, server) = r4_socketpair();
            let mut fresh = Some(client);
            io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(8181))));
            io_fault::install_netns(move || reported);
            let res = backend.get_genid();
            let conntrack = backend.default_conntrack_cleaner().map(|c| c.is_some());
            io_fault::clear();
            let err = res.expect_err("reopen outside the original netns must fail closed");
            assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
            assert!(err.context().contains("reopen"), "{err}");
            assert!(err.detail().contains("namespace"), "{err}");
            assert!(r4_is_retired(&backend), "backend must stay retired");
            assert_eq!(
                r4_next_request_type(&server),
                None,
                "replacement socket must be closed without any request"
            );
            let err = conntrack.expect_err("conntrack cleaner in another netns");
            assert!(err.context().contains("conntrack"), "{err}");
        }

        // Same namespace: the replacement is kept and serves the call.
        let (client, server) = r4_socketpair();
        let mut fresh = Some(client);
        io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(8282))));
        io_fault::install_netns(move || Some(original));
        let server = std::thread::spawn(move || {
            let g = r4_req_seq(&server);
            r4_send(&server, &build_newgen_with_pid(g, 8282, 78));
            server
        });
        let genid = backend.get_genid();
        io_fault::clear();
        let _server = server.join().expect("server");
        assert_eq!(genid.expect("same-netns reopen"), 78);
        assert!(!r4_is_retired(&backend));
        assert_recv_queue_empty(&backend);
    }

    /// R4 P2: reopening adopts the REPLACEMENT socket's `SO_SNDBUF`-derived
    /// send limit (under the socket mutex), so a batch that fits the old
    /// socket but not the new one is rejected before any `send()`.
    #[test]
    fn r4_p2_reopen_adopts_replacement_send_limit() {
        let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        assert_eq!(
            backend.max_datagram_bytes(),
            DEFAULT_MAX_NETLINK_DATAGRAM_BYTES
        );
        *backend.sock.lock().unwrap_or_else(PoisonError::into_inner) = None;
        drop(server_fd);

        let (client, server) = r4_socketpair();
        sockopt::set_socket_send_buffer_size(&client, 4096).expect("shrink SO_SNDBUF");
        let expected = NetlinkNftBackend::send_limit_for(&client);
        assert!(expected < DEFAULT_MAX_NETLINK_DATAGRAM_BYTES, "{expected}");

        let mut txn = simple_table_txn("t_sndbuf");
        let elems = (0u32..400)
            .map(|i| SetElem {
                key: i.to_ne_bytes().to_vec(),
                data: SetElemData::Value(vec![10, 244, 1, 2, 0x1f, 0x90, 0, 0]),
            })
            .collect();
        txn.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: "t_sndbuf".to_owned(),
            set: "ep".to_owned(),
            elems,
        });
        let wire = txn.encode(None).expect("encode").wire.len();
        assert!(
            wire > expected && wire <= DEFAULT_MAX_NETLINK_DATAGRAM_BYTES,
            "wire {wire} vs limit {expected}"
        );

        let mut fresh = Some(client);
        io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(TEST_PORT_ID))));
        let res = backend.apply_transaction(&txn);
        io_fault::clear();
        let err = res.expect_err("batch exceeds the replacement socket's limit");
        assert_eq!(err.kind(), NftErrorKind::InvalidInput, "{err}");
        assert_eq!(backend.max_datagram_bytes(), expected);
        assert_eq!(NftBackend::max_datagram_bytes(&backend), expected);
        assert!(!r4_is_retired(&backend), "replacement stays in service");
        let mut probe = [0u8; 8];
        assert_eq!(
            rustix::net::recv(&server, &mut probe, RecvFlags::DONTWAIT).map(|(n, _)| n),
            Err(rustix::io::Errno::AGAIN),
            "nothing may be sent for an over-limit batch"
        );
    }

    // ---- Astra R4 -> R5: thread netns pin, ENOBUFS dump error, port ID, stale limit ----

    /// Overwrites a frame's `nlmsg_pid`.
    fn r5_with_pid(mut frame: Vec<u8>, pid: u32) -> Vec<u8> {
        if let Some(b) = frame.get_mut(12..16) {
            b.copy_from_slice(&pid.to_ne_bytes());
        }
        frame
    }

    fn r5_newtable(seq: u32, pid: u32, name: &str, userdata: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let s = push_nlmsghdr(&mut out, nft_msg_type(NFT_MSG_NEWTABLE), 0x2, seq);
        push_nfgenmsg(&mut out, NFPROTO_INET, 0);
        push_nla_str(&mut out, 1, name).expect("name");
        push_nla(&mut out, NFTA_TABLE_USERDATA, userdata).expect("udata");
        finalize_nlmsg_at(&mut out, s).expect("fin");
        r5_with_pid(out, pid)
    }

    fn r5_newset(seq: u32, pid: u32, name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let s = push_nlmsghdr(&mut out, nft_msg_type(NFT_MSG_NEWSET), 0x2, seq);
        push_nfgenmsg(&mut out, NFPROTO_INET, 0);
        push_nla_str(&mut out, 1, "rustkube_proxy").expect("tbl");
        push_nla_str(&mut out, 2, name).expect("name");
        finalize_nlmsg_at(&mut out, s).expect("fin");
        r5_with_pid(out, pid)
    }

    /// A backend whose socket is already retired (the next call reopens).
    fn r5_retired_backend() -> NetlinkNftBackend {
        let (backend, server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        *backend.sock.lock().unwrap_or_else(PoisonError::into_inner) = None;
        drop(server_fd);
        backend
    }

    /// R5 P1-1 (a): an unreadable `/proc/thread-self/ns/net` fails closed
    /// everywhere — identity, pin, reopen, conntrack cleaner — and is NEVER
    /// replaced by `/proc/self/ns/net` (which is readable here, so any
    /// fallback would have "succeeded"). No socket is even created.
    #[test]
    fn r5_p1_1_unreadable_thread_netns_fails_closed_without_self_fallback() {
        const MISSING: &str = "/nonexistent/rk-r5/thread-self/ns/net";
        assert!(
            std::fs::metadata("/proc/self/ns/net").is_ok(),
            "precondition: the leader's namespace is readable"
        );
        let backend = r5_retired_backend();
        let reopens = std::rc::Rc::new(Cell::new(0usize));
        let cts = std::rc::Rc::new(Cell::new(0usize));
        let (r, c) = (reopens.clone(), cts.clone());
        io_fault::set_netns_path(Some(MISSING.to_owned()));
        io_fault::install_reopen(move || {
            r.set(r.get() + 1);
            None
        });
        io_fault::install_ct_socket(move || {
            c.set(c.get() + 1);
            None
        });
        let ident = NetnsId::current();
        let pin = NetnsPin::pin_current();
        let genid = backend.get_genid();
        let conntrack = backend.default_conntrack_cleaner().map(|c| c.is_some());
        io_fault::clear();

        for err in [
            ident.expect_err("identity"),
            pin.expect_err("pin"),
            genid.expect_err("reopen"),
            conntrack.expect_err("conntrack"),
        ] {
            assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
            assert!(err.to_string().contains(MISSING), "{err}");
            assert!(!err.to_string().contains("/proc/self/"), "{err}");
        }
        assert_eq!(reopens.get(), 0, "no replacement socket may be created");
        assert_eq!(cts.get(), 0, "no conntrack socket may be created");
        assert!(r4_is_retired(&backend));
    }

    /// R5 P1-1 (b): the creating thread's namespace is sampled immediately
    /// before AND after `socket()`; a switch across creation (either sample
    /// mismatching) fails closed, and a socket already created is CLOSED
    /// without any request — for the reopen and the conntrack cleaner alike.
    #[test]
    fn r5_p1_1_netns_switch_across_socket_creation_fails_closed() {
        let original = test_netns();
        let other = NetnsId {
            dev: original.dev,
            ino: original.ino ^ 1,
        };
        let backend = r5_retired_backend();

        // [before, after] samples; only `[original, original]` may succeed.
        for (before, after) in [(original, other), (other, original)] {
            // Fresh `[before, after]` sample sequence for each creation.
            let bracket = move || {
                let samples = Cell::new(0usize);
                io_fault::install_netns(move || {
                    let n = samples.get();
                    samples.set(n + 1);
                    Some(if n == 0 { before } else { after })
                });
            };
            let (client, server) = r4_socketpair();
            let created = std::rc::Rc::new(Cell::new(false));
            let flag = created.clone();
            let mut fresh = Some(client);
            io_fault::install_reopen(move || {
                flag.set(true);
                fresh.take().map(|fd| (fd, Some(8383)))
            });
            let (ct_client, ct_server) = r4_socketpair();
            let ct_created = std::rc::Rc::new(Cell::new(false));
            let ct_flag = ct_created.clone();
            let mut ct_fresh = Some(ct_client);
            io_fault::install_ct_socket(move || {
                ct_flag.set(true);
                ct_fresh.take()
            });
            bracket();
            let res = backend.get_genid();
            bracket();
            let conntrack = backend.default_conntrack_cleaner().map(|c| c.is_some());
            // Created sockets were dropped by the failing call itself: the
            // peers see EOF while the hooks (and nothing else) are still live.
            let (peer, ct_peer) = if before == original {
                (
                    r4_next_request_type(&server),
                    r4_next_request_type(&ct_server),
                )
            } else {
                (None, None)
            };
            io_fault::clear();

            let when = if before == original {
                "after"
            } else {
                "before"
            };
            let err = res.expect_err("namespace switch across reopen");
            assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
            assert!(err.context().contains("reopen"), "{err}");
            assert!(
                err.detail().contains(&format!("({when} socket creation)")),
                "{err}"
            );
            let err = conntrack.expect_err("namespace switch across conntrack socket");
            assert!(err.context().contains("conntrack"), "{err}");
            assert!(
                err.detail().contains(&format!("({when} socket creation)")),
                "{err}"
            );
            assert_eq!(created.get(), before == original);
            assert_eq!(ct_created.get(), before == original);
            assert_eq!(peer, None, "replacement socket closed without any request");
            assert_eq!(ct_peer, None, "conntrack socket closed without any request");
            assert!(r4_is_retired(&backend), "backend must stay retired");
        }

        // Both samples in the pinned namespace: the replacement serves the call.
        let (client, server) = r4_socketpair();
        let mut fresh = Some(client);
        io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(8484))));
        io_fault::install_netns(move || Some(original));
        let server = std::thread::spawn(move || {
            let g = r4_req_seq(&server);
            r4_send(&server, &build_newgen_with_pid(g, 8484, 79));
            server
        });
        let genid = backend.get_genid();
        io_fault::clear();
        let _server = server.join().expect("server");
        assert_eq!(genid.expect("same-netns reopen"), 79);
        assert!(!r4_is_retired(&backend));
    }

    /// R5 P1-2 (c): the backend holds ONE live descriptor on its namespace
    /// for its whole lifetime — across repeated retirement and reopen it is
    /// never closed or replaced, and `fstat` on it keeps reporting the
    /// pinned identity (so that identity cannot be reassigned to a new
    /// namespace while the backend exists).
    #[test]
    fn r5_p1_2_pinned_netns_handle_lives_across_retirement_and_reopen() {
        use std::os::fd::AsRawFd as _;

        let (backend, server_fd) = r2_backend(8585, false, 0);
        let pinned = backend.netns.id;
        let raw = backend.netns.handle.as_raw_fd();
        assert_eq!(pinned, test_netns());
        assert_eq!(backend.netns.handle_identity().expect("fstat pin"), pinned);
        drop(server_fd);

        for (round, genid) in [(0u32, 90u32), (1, 91)] {
            // Retire the live socket (its fd is closed).
            *backend.sock.lock().unwrap_or_else(PoisonError::into_inner) = None;
            assert_eq!(backend.netns.handle.as_raw_fd(), raw, "round {round}");
            assert_eq!(backend.netns.handle_identity().expect("fstat"), pinned);

            let (client, server) = r4_socketpair();
            let mut fresh = Some(client);
            io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(8585))));
            let server = std::thread::spawn(move || {
                let g = r4_req_seq(&server);
                r4_send(&server, &build_newgen_with_pid(g, 8585, genid));
                server
            });
            let got = backend.get_genid();
            io_fault::clear();
            let _server = server.join().expect("server");
            assert_eq!(got.expect("reopen in the pinned namespace"), genid);
            assert_eq!(backend.netns.id, pinned, "never re-pinned");
            assert_eq!(
                backend.netns.handle.as_raw_fd(),
                raw,
                "same live descriptor"
            );
            assert_eq!(backend.netns.handle_identity().expect("fstat"), pinned);
        }
    }

    /// R5 P1-3: a correlated `NLMSG_ERROR(-ENOBUFS)` (Linux leaves
    /// `cb_running` set) followed by `EAGAIN` with NO `NLMSG_DONE` retires the
    /// socket and sends nothing more; a pre-start `ENOENT` (drain fine) keeps
    /// the socket in service.
    #[test]
    fn r5_p1_3_enobufs_dump_error_requires_done_or_retires() {
        let enobufs = rustix::io::Errno::NOBUFS.raw_os_error();

        // GETTABLE probe and GETCHAIN inventory (retry budget 1: no retry).
        for inventory in [false, true] {
            let (backend, server_fd) = r2_backend(7070, false, 1);
            let server = std::thread::spawn(move || {
                let seq = r4_req_seq(&server_fd);
                r4_send(&server_fd, &build_nlmsg_err_with_pid(seq, 7070, -enobufs));
                r4_next_request_type(&server_fd)
            });
            let err = if inventory {
                backend
                    .list_table_objects("rustkube_proxy")
                    .expect_err("ENOBUFS dump")
            } else {
                backend
                    .probe_table_owner("rustkube_proxy")
                    .expect_err("ENOBUFS dump")
            };
            assert_eq!(err.kind(), NftErrorKind::Kernel { errno: enobufs }, "{err}");
            assert!(err.detail().contains("terminator"), "{err}");
            assert!(err.detail().contains("retired"), "{err}");
            assert!(
                r4_is_retired(&backend),
                "ENOBUFS without NLMSG_DONE must retire"
            );
            assert_eq!(
                server.join().expect("server"),
                None,
                "no request may follow on the retired socket (inventory={inventory})"
            );
        }

        // ENOBUFS error, then the dump's own NLMSG_DONE is queued: kept.
        {
            let (backend, server_fd) = r2_backend(7171, false, 0);
            let server = std::thread::spawn(move || {
                let seq = r4_req_seq(&server_fd);
                let mut dgram = build_nlmsg_err_with_pid(seq, 7171, -enobufs);
                dgram.extend_from_slice(&r5_with_pid(r4_done(seq), 7171));
                r4_send(&server_fd, &dgram);
                let g = r4_req_seq(&server_fd);
                r4_send(&server_fd, &build_newgen_with_pid(g, 7171, 46));
                server_fd
            });
            let err = backend
                .probe_table_owner("rustkube_proxy")
                .expect_err("ENOBUFS dump");
            assert!(!err.detail().contains("retired"), "{err}");
            assert_eq!(backend.get_genid().expect("reused socket"), 46);
            let _server_fd = server.join().expect("server");
        }

        // Pre-start ENOENT, drain reaches EAGAIN: socket stays in service.
        {
            let (backend, server_fd) = r2_backend(7272, false, 0);
            let server = std::thread::spawn(move || {
                let seq = r4_req_seq(&server_fd);
                r4_send(
                    &server_fd,
                    &build_nlmsg_err_with_pid(seq, 7272, -ERRNO_ENOENT),
                );
                let g = r4_req_seq(&server_fd);
                r4_send(&server_fd, &build_newgen_with_pid(g, 7272, 47));
                server_fd
            });
            let err = backend
                .probe_table_owner("rustkube_proxy")
                .expect_err("ENOENT dump");
            assert_eq!(
                err.kind(),
                NftErrorKind::Kernel {
                    errno: ERRNO_ENOENT
                }
            );
            assert!(!r4_is_retired(&backend));
            assert_recv_queue_empty(&backend);
            assert_eq!(backend.get_genid().expect("reused socket"), 47);
            let _server_fd = server.join().expect("server");
        }

        // Unit level: only pre-start errnos terminate a dump.
        for errno in [
            ERRNO_ENOENT,
            ERRNO_EINVAL,
            ERRNO_EPERM,
            ERRNO_EACCES,
            ERRNO_EOPNOTSUPP,
        ] {
            assert!(
                dump_terminator_seen(&build_nlmsg_err_with_pid(5, 1, -errno), 5, 1),
                "{errno}"
            );
        }
        for errno in [
            enobufs,
            ERRNO_EAGAIN,
            ERRNO_EBUSY,
            rustix::io::Errno::INTR.raw_os_error(),
            rustix::io::Errno::NOMEM.raw_os_error(),
        ] {
            assert!(
                !dump_terminator_seen(&build_nlmsg_err_with_pid(5, 1, -errno), 5, 1),
                "{errno} must not end a dump"
            );
        }
    }

    /// R5 P1-4: a matching-sequence `NLMSG_DONE` from ANOTHER port ID that
    /// arrives before the real records is ignored by live GETTABLE /
    /// GETCHAIN / GETSET dumps: the probe still reports `Present`, the
    /// inventory is complete, and the real `NLMSG_DONE` is consumed.
    #[test]
    fn r5_p1_4_wrong_port_done_does_not_complete_live_dumps() {
        const MINE: u32 = 6060;
        const THEIRS: u32 = 6061;

        let (backend, server_fd) = r2_backend(MINE, false, 0);
        let server = std::thread::spawn(move || {
            let seq = r4_req_seq(&server_fd);
            r4_send(&server_fd, &r5_with_pid(r4_done(seq), THEIRS));
            r4_send(
                &server_fd,
                &build_nlmsg_err_with_pid(seq, THEIRS, -ERRNO_ENOENT),
            );
            r4_send(&server_fd, &r5_newtable(seq, MINE, "rustkube_proxy", b"mk"));
            r4_send(&server_fd, &r5_with_pid(r4_done(seq), MINE));

            let seq = r4_req_seq(&server_fd);
            let mut dgram = r5_with_pid(r4_done(seq), THEIRS);
            dgram.extend_from_slice(&r5_with_pid(r4_newchain(seq, 0, "ghost"), THEIRS));
            r4_send(&server_fd, &dgram);
            r4_send(
                &server_fd,
                &r5_with_pid(r4_newchain(seq, 0, "c_real"), MINE),
            );
            r4_send(&server_fd, &r5_with_pid(r4_done(seq), MINE));

            let seq = r4_req_seq(&server_fd);
            r4_send(&server_fd, &r5_with_pid(r4_done(seq), THEIRS));
            r4_send(&server_fd, &r5_newset(seq, MINE, "s_real"));
            r4_send(&server_fd, &r5_with_pid(r4_done(seq), MINE));
            server_fd
        });
        let probe = backend.probe_table_owner("rustkube_proxy");
        let inventory = backend.list_table_objects("rustkube_proxy");
        let _server_fd = server.join().expect("server");
        assert_eq!(
            probe.expect("probe"),
            TableOwnerProbe::Present {
                userdata: Some(b"mk".to_vec())
            }
        );
        let inventory = inventory.expect("inventory");
        assert_eq!(inventory.regular_chains, vec!["c_real".to_owned()]);
        assert_eq!(inventory.sets, vec!["s_real".to_owned()]);
        assert!(!r4_is_retired(&backend));
        assert_recv_queue_empty(&backend);
    }

    /// R5 P2: the batch-size preflight runs AFTER the reopen, against the
    /// replacement socket's limit: a retired small-limit socket never blocks
    /// a larger batch that fits the larger-limit replacement.
    #[test]
    fn r5_p2_preflight_uses_replacement_socket_limit() {
        let backend = r5_retired_backend();
        backend.max_datagram_bytes.store(4096, Ordering::Release);

        let (client, server) = r4_socketpair();
        sockopt::set_socket_send_buffer_size(&client, 1024 * 1024).expect("grow SO_SNDBUF");
        let expected = NetlinkNftBackend::send_limit_for(&client);

        let mut txn = simple_table_txn("t_sndbuf_big");
        let elems = (0u32..400)
            .map(|i| SetElem {
                key: i.to_ne_bytes().to_vec(),
                data: SetElemData::Value(vec![10, 244, 1, 2, 0x1f, 0x90, 0, 0]),
            })
            .collect();
        txn.push(NftOp::AddSetElems {
            family: NFPROTO_INET,
            table: "t_sndbuf_big".to_owned(),
            set: "ep".to_owned(),
            elems,
        });
        let wire = txn.encode(None).expect("encode").wire.len();
        assert!(
            wire > 4096 && wire <= expected,
            "wire {wire} vs limit {expected}"
        );

        let server = std::thread::spawn(move || {
            let mut buf = vec![0u8; 1024 * 1024];
            let batch = recv_datagram_headers(&server, &mut buf).expect("batch datagram");
            assert_eq!(
                batch.first().map(|h| h.msg_type),
                Some(NFNL_MSG_BATCH_BEGIN)
            );
            let fence = recv_datagram_headers(&server, &mut buf).expect("fence");
            let g = fence.first().expect("fence header").seq;
            r4_send(&server, &build_newgen_with_pid(g, 0, 52));
            server
        });
        let mut fresh = Some(client);
        io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(TEST_PORT_ID))));
        let res = backend.apply_transaction(&txn);
        io_fault::clear();
        let _server = server.join().expect("server");
        let stats = res.expect("larger batch commits on the larger-limit replacement");
        assert_eq!(stats.wire_bytes, wire);
        assert_eq!(backend.max_datagram_bytes(), expected);
        assert!(!r4_is_retired(&backend));
        assert_recv_queue_empty(&backend);
    }

    // ---- Astra R5 -> R6: mandatory port ID, pinned route discovery, nlmsgerr length ----

    /// R6 P1-1: a socket whose port ID cannot be verified — `getsockname`
    /// fails, or reports port `0` — is NEVER put into service: the reopen
    /// fails closed, the replacement is closed before any request, and the
    /// backend stays retired.
    #[test]
    fn r6_p1_1_unverified_port_id_fails_reopen_closed() {
        let backend = r5_retired_backend();
        for port in [None, Some(0u32)] {
            let (client, server) = r4_socketpair();
            let created = std::rc::Rc::new(Cell::new(false));
            let flag = created.clone();
            let mut fresh = Some(client);
            io_fault::install_reopen(move || {
                flag.set(true);
                fresh.take().map(|fd| (fd, port))
            });
            let res = backend.get_genid();
            // The failed reopen dropped the replacement: the peer sees EOF.
            let peer = r4_next_request_type(&server);
            io_fault::clear();

            let err = res.expect_err("unverified port ID must fail the reopen");
            assert_eq!(err.kind(), NftErrorKind::Io, "{port:?}: {err}");
            assert!(err.context().contains("reopen"), "{port:?}: {err}");
            assert!(err.detail().contains("port ID"), "{port:?}: {err}");
            assert!(
                created.get(),
                "{port:?}: the replacement socket was created"
            );
            assert_eq!(
                peer, None,
                "{port:?}: replacement closed without any request"
            );
            assert!(
                r4_is_retired(&backend),
                "{port:?}: backend must stay retired"
            );
        }

        // A verified non-zero port ID serves the call (and filters by it).
        let (client, server) = r4_socketpair();
        let mut fresh = Some(client);
        io_fault::install_reopen(move || fresh.take().map(|fd| (fd, Some(8686))));
        let server = std::thread::spawn(move || {
            let g = r4_req_seq(&server);
            r4_send(&server, &build_newgen_with_pid(g, 8687, 1));
            r4_send(&server, &build_newgen_with_pid(g, 8686, 93));
            server
        });
        let genid = backend.get_genid();
        io_fault::clear();
        let _server = server.join().expect("server");
        assert_eq!(genid.expect("verified reopen"), 93);
        assert!(!r4_is_retired(&backend));
    }

    /// R6 P1-1: the INITIAL open verifies the port ID the same way — a
    /// failing `getsockname`, a port ID `0`, or a non-netlink address fails
    /// `open` closed (the socket is dropped, never returned unfiltered).
    #[test]
    fn r6_p1_1_unverified_port_id_fails_initial_open_closed() {
        // Unit level: only a successfully read non-zero port is accepted.
        let ctx = "r6 open";
        assert_eq!(
            NetlinkNftBackend::verified_port_id(Ok(77), ctx)
                .ok()
                .map(NonZeroU32::get),
            Some(77)
        );
        let zero = NetlinkNftBackend::verified_port_id(Ok(0), ctx).expect_err("port 0");
        assert!(zero.detail().contains("port ID 0"), "{zero}");
        let failed = NetlinkNftBackend::verified_port_id(
            Err(NftError::from_os_errno(
                rustix::io::Errno::BADF,
                NftErrorKind::Io,
                "getsockname NETLINK_NETFILTER",
            )),
            ctx,
        )
        .expect_err("getsockname error");
        assert_eq!(failed.kind(), NftErrorKind::Io, "{failed}");
        assert!(failed.detail().contains("failing closed"), "{failed}");
        // A non-netlink socket's address is rejected, never read as "no port".
        let (unix, _peer) = r4_socketpair();
        assert!(NetlinkNftBackend::getsockname_port(&unix).is_err());

        // End to end through `open` (when this host can create a
        // NETLINK_NETFILTER socket at all; otherwise `open` fails anyway).
        for hooked in [Ok(0u32), Err(rustix::io::Errno::BADF)] {
            let calls = std::rc::Rc::new(Cell::new(0usize));
            let c = calls.clone();
            io_fault::install_getsockname(move || {
                c.set(c.get() + 1);
                Some(hooked)
            });
            let res = NetlinkNftBackend::open();
            io_fault::clear();
            let Err(err) = res else {
                panic!("{hooked:?}: open must fail closed on an unverified port ID");
            };
            if calls.get() > 0 {
                assert_eq!(err.kind(), NftErrorKind::Io, "{hooked:?}: {err}");
                assert!(err.context().contains("NetlinkNftBackend::open"), "{err}");
                assert!(err.detail().contains("port ID"), "{hooked:?}: {err}");
            }
        }
    }

    /// R6 P2: a truncated `NLMSG_ERROR` (`nlmsg_len < 16 + 20`) is NOT a dump
    /// terminator — even with a whitelisted errno — so it can never
    /// authorize socket reuse: the dump fails and the socket is retired.
    #[test]
    fn r6_p2_truncated_nlmsg_error_is_not_a_dump_terminator() {
        /// `NLMSG_ERROR(errno)` for `(seq, pid)` truncated to `total` bytes
        /// (`nlmsg_len == total`).
        fn short_err(seq: u32, pid: u32, errno: i32, total: usize) -> Vec<u8> {
            let mut frame = build_nlmsg_err_with_pid(seq, pid, errno);
            frame.truncate(total);
            let len = u32::try_from(total).expect("len");
            if let Some(l) = frame.get_mut(..4) {
                l.copy_from_slice(&len.to_ne_bytes());
            }
            frame
        }

        // Unit level: 20 (header + errno only) and 35 bytes are malformed;
        // the full 36-byte `nlmsghdr` + `nlmsgerr` prefix terminates.
        let full = NLMSG_HDRLEN + NLMSG_ERROR_MIN_PAYLOAD;
        assert_eq!(full, 36);
        for total in [NLMSG_HDRLEN + 4, full - 1] {
            let frame = short_err(5, 9, -ERRNO_ENOENT, total);
            assert!(
                !dump_terminator_seen(&frame, 5, 9),
                "{total}-byte NLMSG_ERROR"
            );
            // Nothing after a malformed frame is trusted either.
            let mut dgram = frame;
            dgram.resize(align4(dgram.len()), 0);
            dgram.extend_from_slice(&r5_with_pid(r4_done(5), 9));
            assert!(!dump_terminator_seen(&dgram, 5, 9), "{total}: scan stops");
        }
        assert!(dump_terminator_seen(
            &short_err(5, 9, -ERRNO_ENOENT, full),
            5,
            9
        ));

        // End to end: a 20-byte NLMSG_ERROR(-ENOENT) answers the GETTABLE
        // probe and the GETCHAIN inventory dumps; the queue then drains to
        // EAGAIN, but no terminator was seen: retired, nothing more sent.
        for inventory in [false, true] {
            let (backend, server_fd) = r2_backend(7373, false, 1);
            let server = std::thread::spawn(move || {
                let seq = r4_req_seq(&server_fd);
                r4_send(
                    &server_fd,
                    &short_err(seq, 7373, -ERRNO_ENOENT, NLMSG_HDRLEN + 4),
                );
                r4_next_request_type(&server_fd)
            });
            let err = if inventory {
                backend
                    .list_table_objects("rustkube_proxy")
                    .expect_err("truncated NLMSG_ERROR")
            } else {
                backend
                    .probe_table_owner("rustkube_proxy")
                    .expect_err("truncated NLMSG_ERROR")
            };
            assert_ne!(
                err.kind(),
                NftErrorKind::Kernel {
                    errno: ERRNO_ENOENT
                },
                "a truncated frame must never read as ENOENT: {err}"
            );
            assert!(err.detail().contains("retired"), "{err}");
            assert!(
                r4_is_retired(&backend),
                "truncated NLMSG_ERROR must retire (inventory={inventory})"
            );
            assert_eq!(
                server.join().expect("server"),
                None,
                "no request may follow on the retired socket (inventory={inventory})"
            );
        }
    }

    /// R6 P1-2 (a): the backend's `NETLINK_ROUTE` discovery socket is kept
    /// only when the calling thread is in the PINNED namespace immediately
    /// before AND after `socket()`; otherwise route and address discovery
    /// fail closed before any request, and a created socket is closed.
    #[test]
    fn r6_p1_2_route_socket_opener_is_bracketed_by_pinned_netns() {
        use crate::conntrack::{
            discover_local_node_port_addrs_via, discover_local_route_table_via,
        };

        let original = test_netns();
        let other = NetnsId {
            dev: original.dev,
            ino: original.ino ^ 1,
        };
        let (backend, _server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        let opener = backend
            .route_socket_opener()
            .expect("a namespace-pinned backend supplies a route socket opener");
        assert!(FakeNftBackend::new().route_socket_opener().is_none());
        let tailscale = rk_proxy_model::TailscaleConfig::default();

        for (before, after) in [(original, other), (other, original)] {
            for addrs in [false, true] {
                let samples = Cell::new(0usize);
                io_fault::install_netns(move || {
                    let n = samples.get();
                    samples.set(n + 1);
                    Some(if n == 0 { before } else { after })
                });
                let (client, server) = r4_socketpair();
                let created = std::rc::Rc::new(Cell::new(false));
                let flag = created.clone();
                let mut fresh = Some(client);
                io_fault::install_route_socket(move || {
                    flag.set(true);
                    fresh.take()
                });
                let res = if addrs {
                    discover_local_node_port_addrs_via(&tailscale, opener.as_ref()).map(drop)
                } else {
                    discover_local_route_table_via(opener.as_ref()).map(drop)
                };
                let peer = if created.get() {
                    r4_next_request_type(&server)
                } else {
                    None
                };
                io_fault::clear();

                let when = if before == original {
                    "after"
                } else {
                    "before"
                };
                let err = res.expect_err("namespace switch across route socket creation");
                assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
                assert!(
                    err.context().contains("NETLINK_ROUTE discovery socket"),
                    "{err}"
                );
                assert!(
                    err.detail().contains(&format!("({when} socket creation)")),
                    "{err}"
                );
                assert_eq!(created.get(), before == original, "addrs={addrs}");
                assert_eq!(peer, None, "route socket closed without any request");
            }
        }

        // Both samples in the pinned namespace: the socket is handed out.
        let (client, _server) = r4_socketpair();
        let mut fresh = Some(client);
        io_fault::install_route_socket(move || fresh.take());
        io_fault::install_netns(move || Some(original));
        let sock = opener();
        io_fault::clear();
        assert!(sock.is_ok(), "same-namespace route socket");
    }

    /// R6 P1-2 (b): a [`ProxyNftApplier`](crate::applier::ProxyNftApplier)
    /// over a namespace-pinned backend runs its DEFAULT route/address
    /// discovery through the backend's opener: after a namespace switch the
    /// NodePort UDP eviction fails closed — the mismatch is propagated, no
    /// socket is created, no NodePort flow is evicted and the eviction
    /// intent stays pending.
    #[test]
    #[allow(clippy::too_many_lines)]
    #[ignore = "obsolete: exercises the removed scoped-eviction pipeline; removed in the next slice"]
    fn r6_p1_2_applier_default_discovery_fails_closed_on_netns_switch() {
        use crate::applier::ProxyNftApplier;
        use crate::conntrack::FakeConntrackCleaner;
        use rk_api_core::{Service, ServicePort, ServiceSpec};
        use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
        use rk_api_meta::{IntOrString, ObjectMeta};
        use rk_proxy_model::{LABEL_SERVICE_NAME, ProxyConfig, ProxyState, diff};

        /// In-memory nf_tables with a live backend's pinned namespace.
        struct PinnedFake {
            fake: FakeNftBackend,
            netlink: NetlinkNftBackend,
        }
        impl NftBackend for PinnedFake {
            fn apply_transaction(&self, txn: &NftTransaction) -> Result<CommitStats, NftError> {
                self.fake.apply_transaction(txn)
            }
            fn get_genid(&self) -> Result<u32, NftError> {
                self.fake.get_genid()
            }
            fn list_table_objects(&self, table: &str) -> Result<TableInventory, NftError> {
                self.fake.list_table_objects(table)
            }
            fn probe_table_owner(&self, table: &str) -> Result<TableOwnerProbe, NftError> {
                self.fake.probe_table_owner(table)
            }
            fn apply_transaction_at_genid(
                &self,
                txn: &NftTransaction,
                genid: u32,
            ) -> Result<CommitStats, NftError> {
                self.fake.apply_transaction_at_genid(txn, genid)
            }
            fn max_datagram_bytes(&self) -> usize {
                self.fake.max_datagram_bytes()
            }
            fn route_socket_opener(&self) -> Option<RouteSocketOpener> {
                self.netlink.route_socket_opener()
            }
        }

        const NODE_PORT: u16 = 30_253;
        let original = test_netns();
        let other = NetnsId {
            dev: original.dev,
            ino: original.ino ^ 1,
        };
        let (netlink, _server_fd) = r2_backend(TEST_PORT_ID, false, 0);
        let cleaner = FakeConntrackCleaner::new();
        let mut applier = ProxyNftApplier::new(PinnedFake {
            fake: FakeNftBackend::new(),
            netlink,
        })
        .expect("applier")
        .with_conntrack_cleaner(cleaner.clone());

        // Empty `node_port_addresses`: NodePort eviction needs discovery.
        let cfg = ProxyConfig::for_node("node-a");
        assert!(cfg.node_port_addresses.is_empty());
        let svc = Service {
            metadata: ObjectMeta {
                namespace: "default".to_owned(),
                name: "udp-np-netns".to_owned(),
                ..ObjectMeta::default()
            },
            spec: ServiceSpec {
                type_: "NodePort".to_owned(),
                cluster_ip: "10.96.55.1".to_owned(),
                ports: vec![ServicePort {
                    name: "dns".to_owned(),
                    protocol: "UDP".to_owned(),
                    port: 53,
                    target_port: IntOrString::from_int(5353),
                    node_port: i32::from(NODE_PORT),
                    ..ServicePort::default()
                }],
                ..ServiceSpec::default()
            },
            ..Service::default()
        };
        let make_eps = |ips: &[&str]| {
            let mut labels = BTreeMap::new();
            labels.insert(LABEL_SERVICE_NAME.to_owned(), "udp-np-netns".to_owned());
            EndpointSlice {
                metadata: ObjectMeta {
                    namespace: "default".to_owned(),
                    name: "udp-np-netns-eps".to_owned(),
                    labels: Some(labels),
                    ..ObjectMeta::default()
                },
                address_type: "IPv4".to_owned(),
                ports: Some(vec![EndpointPort {
                    name: Some("dns".to_owned()),
                    protocol: Some("UDP".to_owned()),
                    port: Some(5353),
                    app_protocol: None,
                }]),
                endpoints: Some(
                    ips.iter()
                        .map(|ip| Endpoint {
                            addresses: Some(vec![(*ip).to_owned()]),
                            conditions: EndpointConditions {
                                ready: Some(true),
                                serving: Some(true),
                                terminating: Some(false),
                            },
                            node_name: Some("node-a".to_owned()),
                            ..Endpoint::default()
                        })
                        .collect(),
                ),
                ..EndpointSlice::default()
            }
        };
        let st1 = ProxyState::from_snapshots(
            &cfg,
            std::slice::from_ref(&svc),
            &[make_eps(&["10.244.2.10", "10.244.2.11"])],
        );
        applier.sync_full(&st1).expect("initial sync");
        let st2 = ProxyState::from_snapshots(
            &cfg,
            std::slice::from_ref(&svc),
            &[make_eps(&["10.244.2.10"])],
        );

        // The reconciling thread is now in ANOTHER namespace.
        let calls = std::rc::Rc::new(Cell::new(0usize));
        let c = calls.clone();
        io_fault::install_route_socket(move || {
            c.set(c.get() + 1);
            None
        });
        io_fault::install_netns(move || Some(other));
        let res = applier.apply_diff(&diff(&st1, &st2), &st2);
        io_fault::clear();

        let err = res.expect_err("foreign-namespace discovery must fail closed");
        assert_eq!(err.kind(), NftErrorKind::Io, "{err}");
        assert!(
            err.to_string().contains("NETLINK_ROUTE discovery socket"),
            "{err}"
        );
        assert!(
            err.to_string().contains("(before socket creation)"),
            "{err}"
        );
        assert!(err.to_string().contains("pinned namespace"), "{err}");
        assert_eq!(
            calls.get(),
            0,
            "no NETLINK_ROUTE socket may be created in a foreign namespace"
        );
        assert!(
            cleaner
                .evicted()
                .iter()
                .all(|t| t.service_port != NODE_PORT),
            "no NodePort flow may be evicted from foreign-namespace discovery: {:?}",
            cleaner.evicted()
        );
        assert!(
            applier.has_pending_udp_evictions(),
            "the NodePort eviction intent stays pending for a retry"
        );

        // Back in the pinned namespace, the retry discovers through the
        // backend's opener (refused here by the hook: still fails closed).
        let calls = std::rc::Rc::new(Cell::new(0usize));
        let c = calls.clone();
        io_fault::install_route_socket(move || {
            c.set(c.get() + 1);
            None
        });
        io_fault::install_netns(move || Some(original));
        let res = applier.apply_diff(&diff(&st2, &st2), &st2);
        io_fault::clear();
        let err = res.expect_err("refused route socket");
        assert!(err.to_string().contains("route socket refused"), "{err}");
        assert!(
            calls.get() >= 1,
            "default discovery uses the backend's opener"
        );
        assert!(
            cleaner
                .evicted()
                .iter()
                .all(|t| t.service_port != NODE_PORT)
        );
        assert!(applier.has_pending_udp_evictions());
    }
}
