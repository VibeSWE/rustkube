//! Defer formatting until printPod has selected the final reason. A failed
//! container may be superseded by an earlier container or a deletion state.
use super::{ContainerStatus, Row};
use rk_api_core::ContainerStateTerminated;

#[derive(Clone, Copy)]
pub(super) enum PodReason<'a> {
    Text(&'a str),
    Init(&'a str),
    Progress(usize, usize),
    ExitCode(&'static str, i32),
    Signal(&'static str, i32),
}

const _: () = assert!(core::mem::size_of::<PodReason<'static>>() <= 24);

impl PodReason<'_> {
    pub(super) fn push(self, row: &mut Row) {
        match self {
            Self::Text(text) => row.push_str(text),
            Self::Init(reason) => row.push_formatted(format_args!("Init:{reason}")),
            Self::Progress(i, n) => row.push_formatted(format_args!("Init:{i}/{n}")),
            Self::ExitCode(prefix, code) => {
                row.push_formatted(format_args!("{prefix}ExitCode:{code}"));
            }
            Self::Signal(prefix, sig) => row.push_formatted(format_args!("{prefix}Signal:{sig}")),
        }
    }
}

fn terminated(t: &ContainerStateTerminated, init: bool) -> PodReason<'_> {
    if !t.reason.is_empty() {
        return if init {
            PodReason::Init(&t.reason)
        } else {
            PodReason::Text(&t.reason)
        };
    }
    let prefix = if init { "Init:" } else { "" };
    if t.signal == 0 {
        PodReason::ExitCode(prefix, t.exit_code)
    } else {
        PodReason::Signal(prefix, t.signal)
    }
}

pub(super) fn init_reason(
    cs: &ContainerStatus,
    started_sidecar: bool,
    i: usize,
    n: usize,
) -> Option<PodReason<'_>> {
    let term = cs.state.terminated.as_deref();
    if term.is_some_and(|t| t.exit_code == 0) || started_sidecar {
        return None;
    }
    if let Some(t) = term {
        return Some(terminated(t, true));
    }
    match cs.state.waiting.as_deref() {
        Some(w) if !w.reason.is_empty() && w.reason != "PodInitializing" => {
            Some(PodReason::Init(&w.reason))
        }
        _ => Some(PodReason::Progress(i, n)),
    }
}

pub(super) fn container_reason(cs: &ContainerStatus) -> Option<PodReason<'_>> {
    if let Some(w) = cs.state.waiting.as_deref().filter(|w| !w.reason.is_empty()) {
        return Some(PodReason::Text(&w.reason));
    }
    cs.state.terminated.as_deref().map(|t| terminated(t, false))
}
