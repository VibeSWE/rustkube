//! `--proxy-mode`: nftables-only vs `hybrid`.

use core::fmt;

/// Service proxy dataplane mode.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub enum ProxyMode {
    /// `inet rustkube_proxy` nftables only (the complete Phase-1 dataplane).
    #[default]
    Nftables,
    /// nftables plus the `rk-proxy-ebpf` cgroup socket-LB fast path for
    /// node-local sockets; degrades to nftables-only when BPF is unavailable
    /// (no `CAP_BPF`, no cgroup v2, old kernel) or cannot be kept in sync.
    Hybrid,
}

impl ProxyMode {
    /// Parses a `--proxy-mode` value (`"nftables"` / `"hybrid"`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "nftables" => Some(Self::Nftables),
            "hybrid" => Some(Self::Hybrid),
            _ => None,
        }
    }

    /// Canonical flag value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Hybrid => "hybrid",
        }
    }
}

impl fmt::Display for ProxyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
