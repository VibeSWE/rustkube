//! Bound `ServiceAccountToken` proactive rotation (`min(80% TTL, 24h)`),
//! applied through the atomic `..data` writer.

use std::time::SystemTime;

#[cfg(target_os = "linux")]
use rk_mount::rustix::fd::BorrowedFd;

#[cfg(target_os = "linux")]
use crate::error::Result;
#[cfg(target_os = "linux")]
use crate::payload::Payload;
#[cfg(target_os = "linux")]
use crate::writer::{AtomicWriter, WriteOutcome};

/// Upstream token manager `maxTTL`: refresh at least every 24 hours.
pub const MAX_REFRESH_INTERVAL_SECONDS: u64 = 24 * 60 * 60;

/// Issue / expiry of one `TokenRequest` response (Unix seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TokenLifetime {
    /// `iat`.
    pub issued_at: u64,
    /// `status.expirationTimestamp`.
    pub expires_at: u64,
}

impl TokenLifetime {
    /// Lifetime of a token issued at `issued_at` for `expiration_seconds`.
    #[must_use]
    pub const fn new(issued_at: u64, expiration_seconds: u64) -> Self {
        Self {
            issued_at,
            expires_at: issued_at.saturating_add(expiration_seconds),
        }
    }

    /// Token TTL in seconds.
    #[must_use]
    pub const fn ttl(&self) -> u64 {
        self.expires_at.saturating_sub(self.issued_at)
    }

    /// The instant (Unix seconds) at which the kubelet must proactively
    /// fetch a replacement: `iat + min(80% * TTL, 24h)`, i.e. upstream's
    /// "older than 24h, or within 20% of expiry" rule.
    #[must_use]
    pub const fn refresh_at(&self) -> u64 {
        let eighty = self.ttl() / 5 * 4 + (self.ttl() % 5) * 4 / 5;
        let interval = if eighty < MAX_REFRESH_INTERVAL_SECONDS {
            eighty
        } else {
            MAX_REFRESH_INTERVAL_SECONDS
        };
        self.issued_at.saturating_add(interval)
    }

    /// [`TokenLifetime::refresh_at`] pulled earlier by `jitter` seconds
    /// (upstream adds up to 10s of jitter so a node's pods do not stampede
    /// the API server).
    #[must_use]
    pub const fn refresh_at_with_jitter(&self, jitter: u64) -> u64 {
        let at = self.refresh_at().saturating_sub(jitter);
        if at < self.issued_at {
            self.issued_at
        } else {
            at
        }
    }

    /// `true` once `now` (Unix seconds) has reached the refresh point.
    #[must_use]
    pub const fn needs_refresh(&self, now: u64) -> bool {
        now >= self.refresh_at()
    }
}

/// Seconds since the Unix epoch for `t` (0 before the epoch).
#[must_use]
pub fn unix_seconds(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Tracks the live token of one projected volume and rotates it through
/// the [`AtomicWriter`] when due.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct TokenRotator {
    lifetime: Option<TokenLifetime>,
}

#[cfg(target_os = "linux")]
impl Default for TokenRotator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
impl TokenRotator {
    /// A rotator with no token written yet (first call always fetches).
    #[must_use]
    pub const fn new() -> Self {
        Self { lifetime: None }
    }

    /// Lifetime of the currently written token.
    #[must_use]
    pub const fn lifetime(&self) -> Option<TokenLifetime> {
        self.lifetime
    }

    /// If no token is written yet or the current one has reached
    /// [`TokenLifetime::refresh_at`], calls `fetch` (a `TokenRequest` plus
    /// rebuilding the full projected payload) and writes the result
    /// atomically. Returns `None` when no rotation was due.
    ///
    /// # Errors
    /// Any error from `fetch` or [`AtomicWriter::write_at`]; on error the
    /// previous token stays live and the rotation is retried next call.
    pub fn rotate_if_due(
        &mut self,
        writer: &mut AtomicWriter,
        now: SystemTime,
        fetch: impl FnOnce() -> Result<(Payload, TokenLifetime)>,
    ) -> Result<Option<WriteOutcome>> {
        self.rotate_if_due_with(writer, now, fetch, |_| Ok(()))
    }

    /// [`TokenRotator::rotate_if_due`] with a pre-swap hook run on each newly
    /// staged generation before `..data` is swapped (see
    /// [`AtomicWriter::write_at_with`]). `fsGroup` configured on the writer
    /// ([`AtomicWriter::with_fs_group`]) is applied before the hook.
    ///
    /// # Errors
    /// As [`TokenRotator::rotate_if_due`], plus any error from `on_staged`.
    pub fn rotate_if_due_with(
        &mut self,
        writer: &mut AtomicWriter,
        now: SystemTime,
        fetch: impl FnOnce() -> Result<(Payload, TokenLifetime)>,
        on_staged: impl FnMut(BorrowedFd<'_>) -> Result<()>,
    ) -> Result<Option<WriteOutcome>> {
        if self
            .lifetime
            .is_some_and(|l| !l.needs_refresh(unix_seconds(now)))
        {
            return Ok(None);
        }
        let (payload, lifetime) = fetch()?;
        let outcome = writer.write_at_with(&payload, now, on_staged)?;
        self.lifetime = Some(lifetime);
        Ok(Some(outcome))
    }
}
