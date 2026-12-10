//! Process resource limits raised once at startup of the long-running
//! `rustkube-server-single` server / HA voter and the `rustkube agent`.
//!
//! The server holds one fd per client connection, watch stream, kubelet /
//! runtime stream, WAL segment and Raft peer. systemd and most shells start
//! services with a soft `RLIMIT_NOFILE` of `1024` (hard `524288`), and unlike
//! Go binaries (whose runtime raises soft to hard since Go 1.19, which is
//! what upstream `kube-apiserver` / `kubelet` rely on) a Rust process keeps the
//! soft limit it was given, so parallel conformance or a busy node hits
//! `EMFILE` long before the hard limit. Containers are unaffected: they are
//! forked by `rustkube-anchor`, which raises its own limit independently.

/// Soft limit used when the hard limit is `RLIM_INFINITY` (which `setrlimit`
/// rejects for `RLIMIT_NOFILE`): the kernel's default `fs.nr_open`.
const UNLIMITED_HARD_FALLBACK: u64 = 1 << 20;

/// `RLIMIT_NOFILE` soft limit before and after [`raise_nofile_limit`]
/// (`None` = `RLIM_INFINITY`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NofileRaise {
    /// Soft limit inherited from the parent process.
    pub before: Option<u64>,
    /// Soft limit now in effect.
    pub after: Option<u64>,
}

impl NofileRaise {
    /// One `key=value` log detail, e.g. `soft=1024->524288`.
    #[must_use]
    pub fn detail(self) -> String {
        let fmt = |v: Option<u64>| v.map_or_else(|| "unlimited".to_owned(), |n| n.to_string());
        format!("soft={}->{}", fmt(self.before), fmt(self.after))
    }
}

/// Raises the soft `RLIMIT_NOFILE` to the hard limit (best effort; never
/// lowers it). Returns the before/after soft limits, or `None` when
/// `setrlimit` failed and the inherited limit is unchanged.
#[cfg(unix)]
#[must_use]
pub fn raise_nofile_limit() -> Option<NofileRaise> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let lim = getrlimit(Resource::Nofile);
    let target = lim.maximum.unwrap_or(UNLIMITED_HARD_FALLBACK);
    if lim.current.is_none_or(|soft| soft >= target) {
        return Some(NofileRaise {
            before: lim.current,
            after: lim.current,
        });
    }
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(target),
            maximum: lim.maximum,
        },
    )
    .ok()?;
    Some(NofileRaise {
        before: lim.current,
        after: getrlimit(Resource::Nofile).current,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn raises_soft_nofile_to_hard_and_is_idempotent() {
        use rustix::process::{Resource, getrlimit};
        let raised = raise_nofile_limit().expect("setrlimit soft <= hard is always permitted");
        let lim = getrlimit(Resource::Nofile);
        assert_eq!(raised.after, lim.current);
        let want = lim.maximum.unwrap_or(UNLIMITED_HARD_FALLBACK);
        assert!(lim.current.is_none_or(|soft| soft >= want), "{lim:?}");
        // Already at the hard limit: a second call is a no-op.
        let again = raise_nofile_limit().expect("no-op");
        assert_eq!(again.before, again.after);
        assert_eq!(again.after, lim.current);
    }

    #[test]
    fn detail_formats_unlimited() {
        let r = NofileRaise {
            before: Some(1024),
            after: None,
        };
        assert_eq!(r.detail(), "soft=1024->unlimited");
    }
}
