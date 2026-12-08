//! Exclusive ownership of the proxy's `inet` table per `(network namespace,
//! table)`.
//!
//! An `nf_tables` table has no owner: any process may delete any table. The
//! proxy therefore takes an **exclusive lock** before it ever creates its
//! table and holds it until its own teardown: a bound socket in the
//! *abstract* `AF_UNIX` namespace named [`OWNERSHIP_NAME_PREFIX`]` + table`.
//! The abstract namespace is scoped to the network namespace, so the lock is
//! exactly per `(netns, table)`; a second live instance in the same netns
//! gets `EADDRINUSE` and refuses to start, and the kernel releases the lock
//! when the holder exits — however it exits — so a crash never strands it.
//!
//! [`crate::ProxyNftApplier::teardown_owned`] issues `DeleteTable` only with
//! a matching [`TableOwnership`] and only when that applier itself created
//! the table (R4 P1-3: an exclusive `NLM_F_EXCL` create carrying its
//! per-instance `NFTA_TABLE_USERDATA` owner marker, verified against the
//! live table after an ambiguous commit): no instance ever deletes a table
//! it never established. R5: a same-named table it did not create is
//! refused outright (never programmed), and the delete itself is pinned to
//! the ruleset generation read before the owner probe.

use rustix::fd::OwnedFd;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use crate::error::{NftError, NftErrorKind};

/// Abstract-socket name prefix of the ownership lock (`inet` family).
pub const OWNERSHIP_NAME_PREFIX: &str = "rustkube-nft-owner/inet/";

/// Held exclusive ownership of `inet <table>` in the current network
/// namespace (released on drop or process exit).
#[derive(Debug)]
pub struct TableOwnership {
    table: String,
    _lock: OwnedFd,
}

impl TableOwnership {
    /// Acquires the lock for `table` in the calling thread's network
    /// namespace.
    ///
    /// # Errors
    /// [`NftErrorKind::InvalidInput`] for an empty / over-long / NUL name,
    /// [`NftErrorKind::Kernel`] `EADDRINUSE` when another live instance owns
    /// the table, other socket errors as classified by
    /// [`NftError::from_os_errno`].
    pub fn acquire(table: &str) -> Result<Self, NftError> {
        Self::acquire_named(&format!("{OWNERSHIP_NAME_PREFIX}{table}"), table)
    }

    /// Binds the abstract lock socket `lock_name` as the ownership of
    /// `inet <table>` ([`Self::acquire`], or a fake ruleset's own lock:
    /// [`crate::FakeNftBackend::acquire_table_ownership`]).
    pub(crate) fn acquire_named(lock_name: &str, table: &str) -> Result<Self, NftError> {
        if table.is_empty() || table.len() > 64 || table.contains('\0') {
            return Err(NftError::new(
                NftErrorKind::InvalidInput,
                "table ownership",
                format!("invalid table name {table:?}"),
            ));
        }
        let lock = rustix::net::socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|e| NftError::from_os_errno(e, NftErrorKind::Io, "table ownership socket"))?;
        let addr = SocketAddrUnix::new_abstract_name(lock_name.as_bytes()).map_err(|e| {
            NftError::from_os_errno(e, NftErrorKind::InvalidInput, "table ownership name")
        })?;
        match rustix::net::bind(&lock, &addr) {
            Ok(()) => Ok(Self {
                table: table.to_owned(),
                _lock: lock,
            }),
            Err(rustix::io::Errno::ADDRINUSE) => Err(NftError::kernel(
                rustix::io::Errno::ADDRINUSE.raw_os_error(),
                "table ownership",
                format!("inet {table} is owned by another live rk-proxy in this network namespace"),
            )),
            Err(e) => Err(NftError::from_os_errno(
                e,
                NftErrorKind::Io,
                "table ownership bind",
            )),
        }
    }

    /// The owned table.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }
}

#[cfg(test)]
mod tests {
    use super::TableOwnership;

    #[test]
    fn ownership_is_exclusive_per_table_and_released_on_drop() {
        let t = format!("rk_own_test_{}", std::process::id());
        let a = TableOwnership::acquire(&t).unwrap();
        assert_eq!(a.table(), t);
        let e = TableOwnership::acquire(&t).unwrap_err();
        assert!(
            e.to_string().contains("owned by another live rk-proxy"),
            "{e}"
        );
        // A different table is independent.
        let other = TableOwnership::acquire(&format!("{t}_b")).unwrap();
        drop(a);
        let again = TableOwnership::acquire(&t).unwrap();
        drop((again, other));
        assert!(TableOwnership::acquire("").is_err());
        assert!(TableOwnership::acquire(&"x".repeat(65)).is_err());
    }

    /// A [`FakeNftBackend`]-scoped lock is exclusive per `(backend
    /// instance, table)`, independent of other fake instances and of the
    /// real per-netns lock, and released on drop.
    #[test]
    fn fake_backend_ownership_is_scoped_to_the_backend_instance() {
        use crate::FakeNftBackend;

        let t = "rustkube_proxy";
        let (a, b) = (FakeNftBackend::new(), FakeNftBackend::new());
        let own_a = a.acquire_table_ownership(t).unwrap();
        assert_eq!(own_a.table(), t);
        let e = a.acquire_table_ownership(t).unwrap_err();
        assert!(
            e.to_string().contains("owned by another live rk-proxy"),
            "{e}"
        );
        // Another fake ruleset, another table of the same one: independent.
        let own_b = b.acquire_table_ownership(t).unwrap();
        let other = a.acquire_table_ownership("rustkube_proxy_b").unwrap();
        drop(own_a);
        let again = a.acquire_table_ownership(t).unwrap();
        drop((again, own_b, other));
        assert!(a.acquire_table_ownership("").is_err());
        assert!(a.acquire_table_ownership(&"x".repeat(65)).is_err());
    }
}
