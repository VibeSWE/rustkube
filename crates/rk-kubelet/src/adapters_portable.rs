//! Portable subset of [`crate::adapters`] on non-Linux targets.
//!
//! Linux-specific adapters (`CniNetwork` via `rk-cni` and `OciImageService`
//! via `rustkube-oci`) are compiled only on Linux. Non-Linux hosts share the
//! pure-Rust [`CniAddGate`] admission gate and [`strip_prefix_len`] helper.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// `IP/prefix` -> `IP`.
#[must_use]
pub fn strip_prefix_len(addr: &str) -> String {
    addr.split_once('/').map_or(addr, |(ip, _)| ip).to_owned()
}

/// Shared admission gate for new pod network `ADD` operations.
#[derive(Clone, Debug)]
pub struct CniAddGate(Arc<CniAddGateInner>);

#[derive(Debug)]
struct CniAddGateInner {
    open: AtomicBool,
    epoch: AtomicU64,
    changed: tokio::sync::Notify,
}

impl CniAddGate {
    /// A gate that refuses `ADD` until [`Self::open`].
    #[must_use]
    pub fn closed() -> Self {
        Self(Arc::new(CniAddGateInner {
            open: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            changed: tokio::sync::Notify::new(),
        }))
    }

    /// Opens (`true`) or closes (`false`) the gate, bumping [`Self::epoch`]
    /// and waking all [`Self::wait_changed`] waiters when the state changes.
    pub fn set(&self, open: bool) {
        if self.0.open.swap(open, Ordering::SeqCst) != open {
            self.0.epoch.fetch_add(1, Ordering::SeqCst);
            self.0.changed.notify_waiters();
        }
    }

    /// Admits new `ADD`s.
    pub fn open(&self) {
        self.set(true);
    }

    /// Refuses new `ADD`s (in-flight ones are not interrupted).
    pub fn close(&self) {
        self.set(false);
    }

    /// Whether new `ADD`s are admitted.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.0.open.load(Ordering::SeqCst)
    }

    /// Monotonic transition counter; bumps once on every open/close flip.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.0.epoch.load(Ordering::SeqCst)
    }

    /// Resolves once the gate has transitioned at least once since `seen`.
    pub async fn wait_changed(&self, seen: u64) {
        loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.epoch.load(Ordering::SeqCst) != seen {
                return;
            }
            notified.await;
        }
    }

    /// Returns `true` when no gate is set or the gate is open.
    #[must_use]
    pub fn admits(gate: Option<&Self>) -> bool {
        gate.is_none_or(Self::is_open)
    }
}
