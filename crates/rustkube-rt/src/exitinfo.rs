//! Exit-code recovery: `PIDFD_INFO_EXIT` (Linux 6.15+) with a clean `< 6.15` fallback.
//!
//! The anchor reaps every container immediately (it is the subreaper), so the classic
//! `waitid` status is consumed by a process that is *not* `rustkube-rt`. On 6.15+ the
//! kernel stashes that status on the pidfs inode at reap time, so any holder of the
//! pidfd — including a freshly respawned `rustkube-rt` that received it via
//! `SCM_RIGHTS` — can read it back with `PIDFD_GET_INFO` + `PIDFD_INFO_EXIT`.

use std::fmt;
use std::io;
use std::os::fd::AsFd;
use std::process::Command;
use std::time::Duration;

use crate::sys;

/// `PIDFD_INFO_PID`.
pub const PIDFD_INFO_PID: u64 = 1 << 0;
/// `PIDFD_INFO_CGROUPID`.
pub const PIDFD_INFO_CGROUPID: u64 = 1 << 2;
/// `PIDFD_INFO_EXIT` (Linux 6.15+).
pub const PIDFD_INFO_EXIT: u64 = 1 << 3;

/// Exit code reported when the real status is unrecoverable (`< 6.15` kernel and no
/// anchor-recorded status): kubelet maps it to `ContainerStatusUnknown`, matching
/// upstream's 137 for containers whose runtime state vanished.
pub const UNKNOWN_EXIT_CODE: i32 = 137;

/// How long a probe-validated (6.15+) kernel may take to publish `PIDFD_INFO_EXIT`
/// (the anchor reaps on the same wakeup, so this is normally < 1 ms).
pub const EXIT_PUBLISH_DEADLINE: Duration = Duration::from_secs(2);
/// How long a pidfd-ready exit stays pending waiting for the anchor's `Reaped` note
/// before it degrades to [`UNKNOWN_EXIT_CODE`]. pidfd readiness and the anchor's
/// `waitpid` race (both are woken by the same exit), and a loaded node can hold the
/// anchor up for seconds, so a short wait reports a false 137 for a clean exit. A live
/// anchor always sends the note, so only a status that is really lost waits this long.
pub const REAPED_NOTE_DEADLINE: Duration = crate::rt::ANCHOR_TIMEOUT;
const _: () = assert!(REAPED_NOTE_DEADLINE.as_millis() > EXIT_PUBLISH_DEADLINE.as_millis());

/// Parsed `major.minor` from `uname -r` (e.g. `7.0.0-gcp` → 7.0).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct KernelVersion {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
}

impl KernelVersion {
    /// First kernel with `PIDFD_INFO_EXIT`.
    pub const PIDFD_INFO_EXIT: Self = Self {
        major: 6,
        minor: 15,
    };
    /// First kernel with the `PIDFD_GET_INFO` ioctl at all.
    pub const PIDFD_GET_INFO: Self = Self {
        major: 6,
        minor: 13,
    };

    /// Parses the leading `major.minor` of a kernel release string.
    #[must_use]
    pub fn parse(release: &str) -> Option<Self> {
        let mut it = release.split(|c: char| !c.is_ascii_digit());
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        Some(Self { major, minor })
    }

    /// Running kernel (`uname(2)`), plus the raw release string.
    #[must_use]
    pub fn running() -> (Option<Self>, String) {
        let uts = rustix::system::uname();
        let release = uts.release().to_string_lossy().into_owned();
        (Self::parse(&release), release)
    }
}

impl fmt::Display for KernelVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Decoded `wait(2)` status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitStatus {
    /// `WIFEXITED`: exit code.
    Exited(i32),
    /// `WIFSIGNALED`: terminating signal (+ core dumped).
    Signaled {
        /// Signal number.
        signal: i32,
        /// `WCOREDUMP`.
        core: bool,
    },
    /// Anything else (stopped/continued never reach a reaped pidfd).
    Other(i32),
}

impl WaitStatus {
    /// Decodes a raw `wait(2)` status word.
    #[must_use]
    pub fn from_raw(raw: i32) -> Self {
        let sig = raw & 0x7f;
        if sig == 0 {
            Self::Exited((raw >> 8) & 0xff)
        } else if sig != 0x7f {
            Self::Signaled {
                signal: sig,
                core: raw & 0x80 != 0,
            }
        } else {
            Self::Other(raw)
        }
    }

    /// Kubernetes `exitCode`: `code` or `128 + signal`.
    #[must_use]
    pub fn k8s_exit_code(self) -> i32 {
        match self {
            Self::Exited(c) => c,
            Self::Signaled { signal, .. } => 128 + signal,
            Self::Other(_) => UNKNOWN_EXIT_CODE,
        }
    }
}

impl fmt::Display for WaitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(c) => write!(f, "exited code={c}"),
            Self::Signaled { signal, core } => write!(f, "signaled signal={signal} core={core}"),
            Self::Other(raw) => write!(f, "other raw={raw:#x}"),
        }
    }
}

/// Raw outcome of one `PIDFD_GET_INFO(PIDFD_INFO_EXIT)` attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoctlOutcome {
    /// ioctl succeeded and `mask` contains `PIDFD_INFO_EXIT`: raw wait status.
    Exit(i32),
    /// ioctl succeeded, no `PIDFD_INFO_EXIT` bit: task alive or not yet reaped
    /// (6.15+), or a 6.13/6.14 kernel that never sets the bit.
    NoExitBit,
    /// `ESRCH`: task gone and the kernel holds no exit info for it.
    Gone,
    /// `ENOTTY`/`EINVAL`/`EOPNOTSUPP`: no `PIDFD_GET_INFO` (< 6.13).
    NoIoctl,
    /// Any other errno (e.g. `EPERM` from a seccomp filter, `EBADF`): a diagnostic, never
    /// conflated with "kernel lacks the feature".
    Error(i32),
}

impl IoctlOutcome {
    /// Classifies an ioctl result.
    #[must_use]
    pub fn from_result(r: &io::Result<sys::PidfdInfoRaw>) -> Self {
        match r {
            Ok(info) if info.mask & PIDFD_INFO_EXIT != 0 => Self::Exit(info.exit_code),
            Ok(_) => Self::NoExitBit,
            Err(e) => match rustix::io::Errno::from_io_error(e) {
                Some(rustix::io::Errno::SRCH) => Self::Gone,
                Some(
                    rustix::io::Errno::NOTTY
                    | rustix::io::Errno::INVAL
                    | rustix::io::Errno::OPNOTSUPP,
                ) => Self::NoIoctl,
                Some(errno) => Self::Error(errno.raw_os_error()),
                None => Self::Error(-1),
            },
        }
    }
}

/// Queries `PIDFD_INFO_EXIT` on `pidfd`.
#[must_use]
pub fn query_exit<Fd: AsFd>(pidfd: Fd) -> IoctlOutcome {
    IoctlOutcome::from_result(&sys::pidfd_get_info(pidfd, PIDFD_INFO_EXIT))
}

/// Whether this host can recover exit codes through `PIDFD_INFO_EXIT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitInfoSupport {
    /// Runtime probe observed a correct `PIDFD_INFO_EXIT` status.
    Supported,
    /// `PIDFD_GET_INFO` exists but never reports exit info (6.13/6.14).
    IoctlWithoutExit,
    /// No `PIDFD_GET_INFO` at all (< 6.13).
    NoIoctl,
    /// The probe itself failed (unexpected errno, or `PIDFD_INFO_EXIT` returned a status
    /// different from the one the probe child exited with). `PIDFD_INFO_EXIT` is not
    /// trusted; exits resolve through the anchor fallback.
    ProbeError,
}

impl ExitInfoSupport {
    /// Static expectation from the kernel version (used to cross-check the probe and to
    /// unit-test the fallback matrix without needing old kernels).
    #[must_use]
    pub fn expected_for(kernel: KernelVersion) -> Self {
        if kernel >= KernelVersion::PIDFD_INFO_EXIT {
            Self::Supported
        } else if kernel >= KernelVersion::PIDFD_GET_INFO {
            Self::IoctlWithoutExit
        } else {
            Self::NoIoctl
        }
    }

    /// Stable token for event lines.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::IoctlWithoutExit => "ioctl-without-exit(<6.15)",
            Self::NoIoctl => "no-ioctl(<6.13)",
            Self::ProbeError => "probe-error",
        }
    }
}

/// Result of the runtime probe: spawn a child that exits with `expect_code`, reap it,
/// then read its status back through `PIDFD_INFO_EXIT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Probe {
    /// Classified support level.
    pub support: ExitInfoSupport,
    /// Raw outcome of the post-reap ioctl.
    pub outcome: IoctlOutcome,
}

/// Probes `PIDFD_INFO_EXIT` by running `cmd` (which must exit with `expect_code`).
///
/// Detects backports/regressions independently of `uname -r`.
///
/// # Errors
/// Spawn/`pidfd_open`/`wait` failures.
pub fn probe(cmd: &mut Command, expect_code: i32) -> io::Result<Probe> {
    let mut child = cmd.spawn()?;
    let pid = rustix::process::Pid::from_child(&child);
    let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())?;
    child.wait()?; // reap: on 6.15+ this publishes the status on the pidfs inode
    let outcome = query_exit(&pidfd);
    Ok(Probe {
        support: classify_probe(outcome, expect_code),
        outcome,
    })
}

/// Maps the post-reap probe outcome to a support level.
///
/// * `Exit(expected)` → [`ExitInfoSupport::Supported`]
/// * `NoExitBit` / `Gone` (6.13/6.14: ioctl present, no exit info for a reaped task) →
///   [`ExitInfoSupport::IoctlWithoutExit`]
/// * `NoIoctl` → [`ExitInfoSupport::NoIoctl`]
/// * `Error(errno)` or `Exit(wrong status)` → [`ExitInfoSupport::ProbeError`]
#[must_use]
pub fn classify_probe(outcome: IoctlOutcome, expect_code: i32) -> ExitInfoSupport {
    match outcome {
        IoctlOutcome::Exit(raw) if WaitStatus::from_raw(raw) == WaitStatus::Exited(expect_code) => {
            ExitInfoSupport::Supported
        }
        IoctlOutcome::NoExitBit | IoctlOutcome::Gone => ExitInfoSupport::IoctlWithoutExit,
        IoctlOutcome::NoIoctl => ExitInfoSupport::NoIoctl,
        IoctlOutcome::Exit(_) | IoctlOutcome::Error(_) => ExitInfoSupport::ProbeError,
    }
}

/// Where a recovered exit status came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitSource {
    /// `PIDFD_GET_INFO` + `PIDFD_INFO_EXIT` (Linux 6.15+): the ADR-007 primary path.
    PidfdInfoExit,
    /// Status the anchor recorded when it reaped the child (`< 6.15` fallback).
    AnchorWaitid,
    /// Nothing recoverable: [`UNKNOWN_EXIT_CODE`] / `ContainerStatusUnknown`.
    Unknown,
}

impl ExitSource {
    /// Stable token for event lines.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PidfdInfoExit => "PIDFD_INFO_EXIT",
            Self::AnchorWaitid => "anchor-waitid",
            Self::Unknown => "unknown(ContainerStatusUnknown)",
        }
    }
}

/// Final decision for one container whose pidfd reported "exited".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitResolution {
    /// Status known.
    Resolved {
        /// Decoded status.
        status: WaitStatus,
        /// Provenance.
        source: ExitSource,
    },
    /// Not resolvable yet: retry shortly. 6.15+: status not published yet; `< 6.15`: the
    /// anchor's `Reaped` note has not arrived yet. Both settle on the anchor's next wakeup.
    Retry,
    /// Give up: report exit 137 / `ContainerStatusUnknown`.
    Unknown,
}

/// The recovery policy, as a pure function so the `< 6.15` matrix is unit-testable on
/// any kernel.
///
/// * On a probe-validated kernel ([`ExitInfoSupport::Supported`]) `PIDFD_INFO_EXIT` wins
///   whenever it is reported; not yet published → `Retry`.
/// * Otherwise (or once a 6.15+ kernel misses [`EXIT_PUBLISH_DEADLINE`]) the anchor's
///   `waitpid` status is used as soon as it is known.
/// * No anchor status yet → `Retry` until the exit has waited [`REAPED_NOTE_DEADLINE`],
///   then `Unknown` (137). `waited` also counts time the caller itself was stalled, so
///   it must read every queued `Reaped` note before it accepts `Unknown`.
#[must_use]
pub fn resolve_exit(
    support: ExitInfoSupport,
    outcome: IoctlOutcome,
    anchor_status: Option<i32>,
    waited: Duration,
) -> ExitResolution {
    if support == ExitInfoSupport::Supported {
        if let IoctlOutcome::Exit(raw) = outcome {
            return ExitResolution::Resolved {
                status: WaitStatus::from_raw(raw),
                source: ExitSource::PidfdInfoExit,
            };
        }
        if waited < EXIT_PUBLISH_DEADLINE {
            return ExitResolution::Retry;
        }
    }
    match anchor_status {
        Some(raw) => ExitResolution::Resolved {
            status: WaitStatus::from_raw(raw),
            source: ExitSource::AnchorWaitid,
        },
        None if waited >= REAPED_NOTE_DEADLINE => ExitResolution::Unknown,
        None => ExitResolution::Retry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_version_parse() {
        assert_eq!(
            KernelVersion::parse("7.0.0-gcp"),
            Some(KernelVersion { major: 7, minor: 0 })
        );
        assert_eq!(
            KernelVersion::parse("6.15.2-arch1-1"),
            Some(KernelVersion {
                major: 6,
                minor: 15
            })
        );
        assert_eq!(
            KernelVersion::parse("6.8.0-1015-gcp"),
            Some(KernelVersion { major: 6, minor: 8 })
        );
        assert_eq!(KernelVersion::parse("garbage"), None);
        assert!(KernelVersion::parse("6.14.11").unwrap() < KernelVersion::PIDFD_INFO_EXIT);
        assert!(KernelVersion::parse("6.15.0").unwrap() >= KernelVersion::PIDFD_INFO_EXIT);
        assert!(KernelVersion::parse("7.0.0-gcp").unwrap() >= KernelVersion::PIDFD_INFO_EXIT);
    }

    #[test]
    fn wait_status_decode() {
        assert_eq!(WaitStatus::from_raw(42 << 8), WaitStatus::Exited(42));
        assert_eq!(WaitStatus::from_raw(0), WaitStatus::Exited(0));
        assert_eq!(
            WaitStatus::from_raw(9),
            WaitStatus::Signaled {
                signal: 9,
                core: false
            }
        );
        assert_eq!(
            WaitStatus::from_raw(0x80 | 11),
            WaitStatus::Signaled {
                signal: 11,
                core: true
            }
        );
        assert_eq!(WaitStatus::from_raw(42 << 8).k8s_exit_code(), 42);
        assert_eq!(WaitStatus::from_raw(9).k8s_exit_code(), 137);
        assert_eq!(WaitStatus::from_raw(15).k8s_exit_code(), 143);
        // stopped (0x7f) is never a terminal status
        assert!(matches!(WaitStatus::from_raw(0x137f), WaitStatus::Other(_)));
    }

    #[test]
    fn expected_support_matrix() {
        let k = |s| KernelVersion::parse(s).unwrap();
        assert_eq!(
            ExitInfoSupport::expected_for(k("7.0.0-gcp")),
            ExitInfoSupport::Supported
        );
        assert_eq!(
            ExitInfoSupport::expected_for(k("6.15.0")),
            ExitInfoSupport::Supported
        );
        assert_eq!(
            ExitInfoSupport::expected_for(k("6.14.9")),
            ExitInfoSupport::IoctlWithoutExit
        );
        assert_eq!(
            ExitInfoSupport::expected_for(k("6.13.0")),
            ExitInfoSupport::IoctlWithoutExit
        );
        assert_eq!(
            ExitInfoSupport::expected_for(k("6.12.40")),
            ExitInfoSupport::NoIoctl
        );
        assert_eq!(
            ExitInfoSupport::expected_for(k("6.8.0-1015-gcp")),
            ExitInfoSupport::NoIoctl
        );
    }

    #[test]
    fn ioctl_outcome_classification() {
        let ok = |mask, exit_code| {
            Ok(sys::PidfdInfoRaw {
                mask,
                exit_code,
                ..sys::PidfdInfoRaw::default()
            })
        };
        assert_eq!(
            IoctlOutcome::from_result(&ok(PIDFD_INFO_EXIT, 42 << 8)),
            IoctlOutcome::Exit(42 << 8)
        );
        assert_eq!(
            IoctlOutcome::from_result(&ok(PIDFD_INFO_PID, 0)),
            IoctlOutcome::NoExitBit
        );
        let err = |e: rustix::io::Errno| Err(io::Error::from(e));
        assert_eq!(
            IoctlOutcome::from_result(&err(rustix::io::Errno::NOTTY)),
            IoctlOutcome::NoIoctl
        );
        assert_eq!(
            IoctlOutcome::from_result(&err(rustix::io::Errno::INVAL)),
            IoctlOutcome::NoIoctl
        );
        assert_eq!(
            IoctlOutcome::from_result(&err(rustix::io::Errno::SRCH)),
            IoctlOutcome::Gone
        );
        assert!(matches!(
            IoctlOutcome::from_result(&err(rustix::io::Errno::BADF)),
            IoctlOutcome::Error(_)
        ));
    }

    /// The `< 6.15` fallback path, exercised on any kernel.
    #[test]
    fn fallback_below_6_15() {
        use ExitInfoSupport::{IoctlWithoutExit, NoIoctl, Supported};
        // 6.13/6.14: ioctl works but never sets the EXIT bit → anchor status, no retry.
        assert_eq!(
            resolve_exit(
                IoctlWithoutExit,
                IoctlOutcome::NoExitBit,
                Some(42 << 8),
                Duration::ZERO
            ),
            ExitResolution::Resolved {
                status: WaitStatus::Exited(42),
                source: ExitSource::AnchorWaitid
            }
        );
        // Reaped task on 6.13/6.14 returns ESRCH → same fallback.
        assert_eq!(
            resolve_exit(
                IoctlWithoutExit,
                IoctlOutcome::Gone,
                Some(9),
                Duration::ZERO
            ),
            ExitResolution::Resolved {
                status: WaitStatus::Signaled {
                    signal: 9,
                    core: false
                },
                source: ExitSource::AnchorWaitid
            }
        );
        // < 6.13: no ioctl, nothing recorded → wait for `Reaped`, then (only past the
        // deadline) ContainerStatusUnknown / 137.
        assert_eq!(
            resolve_exit(NoIoctl, IoctlOutcome::NoIoctl, None, Duration::ZERO),
            ExitResolution::Retry
        );
        assert_eq!(
            resolve_exit(NoIoctl, IoctlOutcome::NoIoctl, None, REAPED_NOTE_DEADLINE),
            ExitResolution::Unknown
        );
        // 6.15+: PIDFD_INFO_EXIT always wins, even if the anchor recorded something.
        assert_eq!(
            resolve_exit(
                Supported,
                IoctlOutcome::Exit(42 << 8),
                Some(7 << 8),
                Duration::ZERO
            ),
            ExitResolution::Resolved {
                status: WaitStatus::Exited(42),
                source: ExitSource::PidfdInfoExit
            }
        );
        // 6.15+ but not yet reaped → retry, then fall back once the deadline passes.
        assert_eq!(
            resolve_exit(Supported, IoctlOutcome::NoExitBit, None, Duration::ZERO),
            ExitResolution::Retry
        );
        assert_eq!(
            resolve_exit(
                Supported,
                IoctlOutcome::NoExitBit,
                None,
                REAPED_NOTE_DEADLINE
            ),
            ExitResolution::Unknown
        );
        // Past the publish deadline: the anchor's status if known, else keep waiting.
        assert_eq!(
            resolve_exit(
                Supported,
                IoctlOutcome::NoExitBit,
                Some(0),
                EXIT_PUBLISH_DEADLINE
            ),
            ExitResolution::Resolved {
                status: WaitStatus::Exited(0),
                source: ExitSource::AnchorWaitid
            }
        );
        assert_eq!(
            resolve_exit(
                Supported,
                IoctlOutcome::NoExitBit,
                None,
                EXIT_PUBLISH_DEADLINE
            ),
            ExitResolution::Retry
        );
        // An unvalidated kernel's `Exit` is ignored in favour of the anchor's status.
        assert_eq!(
            resolve_exit(
                ExitInfoSupport::ProbeError,
                IoctlOutcome::Exit(1 << 8),
                Some(42 << 8),
                Duration::ZERO
            ),
            ExitResolution::Resolved {
                status: WaitStatus::Exited(42),
                source: ExitSource::AnchorWaitid
            }
        );
    }

    /// Regression (Astra P1 #3): on `< 6.15` the pidfd becomes readable before the
    /// anchor's `Reaped` note arrives. The exit must stay pending and resolve to the
    /// *true* code once the note lands — never a premature 137.
    #[test]
    fn fallback_pidfd_before_reaped_resolves_true_code() {
        for support in [
            ExitInfoSupport::IoctlWithoutExit,
            ExitInfoSupport::NoIoctl,
            ExitInfoSupport::ProbeError,
        ] {
            let outcome = match support {
                ExitInfoSupport::NoIoctl => IoctlOutcome::NoIoctl,
                _ => IoctlOutcome::NoExitBit,
            };
            // t0: pidfd readable, anchor has not reaped/notified yet.
            let mut anchor_status = None;
            assert_eq!(
                resolve_exit(support, outcome, anchor_status, Duration::ZERO),
                ExitResolution::Retry,
                "{support:?} must not finalize before Reaped"
            );
            // t1: `Reaped{status=0x2a00}` arrives within the deadline.
            anchor_status = Some(42 << 8);
            let r = resolve_exit(support, outcome, anchor_status, Duration::ZERO);
            assert_eq!(
                r,
                ExitResolution::Resolved {
                    status: WaitStatus::Exited(42),
                    source: ExitSource::AnchorWaitid
                }
            );
            if let ExitResolution::Resolved { status, .. } = r {
                assert_eq!(status.k8s_exit_code(), 42, "not a false 137");
            }
        }
    }

    #[test]
    fn probe_classification_distinguishes_errors() {
        use ExitInfoSupport::{IoctlWithoutExit, NoIoctl, ProbeError, Supported};
        assert_eq!(classify_probe(IoctlOutcome::Exit(42 << 8), 42), Supported);
        assert_eq!(classify_probe(IoctlOutcome::Exit(7 << 8), 42), ProbeError);
        assert_eq!(
            classify_probe(IoctlOutcome::NoExitBit, 42),
            IoctlWithoutExit
        );
        assert_eq!(classify_probe(IoctlOutcome::Gone, 42), IoctlWithoutExit);
        assert_eq!(classify_probe(IoctlOutcome::NoIoctl, 42), NoIoctl);
        assert_eq!(classify_probe(IoctlOutcome::Error(1), 42), ProbeError);
        assert_eq!(classify_probe(IoctlOutcome::Error(9), 42), ProbeError);
    }

    /// `PIDFD_GET_INFO = _IOWR(0xFF, 11, struct pidfd_info /* 64 B */)`.
    #[test]
    fn pidfd_get_info_opcode_pinned() {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert_eq!(sys::PIDFD_GET_INFO_OPCODE, 0xC040_FF0B);
        assert_eq!(std::mem::size_of::<sys::PidfdInfoRaw>(), 64);
    }

    /// Live probe on the running kernel: must agree with `uname -r`.
    #[test]
    fn live_probe_matches_uname() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 42"]);
        let probe = probe(&mut cmd, 42).expect("probe");
        let (kernel, release) = KernelVersion::running();
        println!(
            "uname -r = {release}; PIDFD_INFO_EXIT probe = {:?} ({})",
            probe.outcome,
            probe.support.as_str()
        );
        if let Some(k) = kernel {
            let expected = ExitInfoSupport::expected_for(k);
            // A backport may make an older kernel "Supported"; never the reverse.
            if expected == ExitInfoSupport::Supported {
                assert_eq!(probe.support, ExitInfoSupport::Supported, "{release}");
                assert_eq!(probe.outcome, IoctlOutcome::Exit(42 << 8));
            }
        }
    }
}
