//! Linux `oom_score_adj` validation and application (`-1000..=1000`).

use std::io;

/// Returns `score` when it is within Linux's valid `oom_score_adj` range (`-1000..=1000`).
#[must_use]
pub const fn canonical_oom_score_adj(score: Option<i32>) -> Option<i32> {
    match score {
        Some(s) if s >= -1000 && s <= 1000 => Some(s),
        _ => None,
    }
}

/// Validates a parsed CLI `oom_score_adj` value (`-1000..=1000`).
///
/// # Errors
/// Returns `InvalidInput` when `score` is outside `-1000..=1000`.
pub fn parse(score: i32) -> io::Result<i32> {
    canonical_oom_score_adj(Some(score))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad --oom-score-adj"))
}

/// Writes `score` (`-1000..=1000`) to `/proc/self/oom_score_adj`.
///
/// Mirrors `runc`'s `SetOomScoreAdj`: lowering `oom_score_adj` inside a
/// non-initial (rootless/unprivileged) user namespace without `CAP_SYS_RESOURCE`
/// in the initial user namespace returns `EACCES`/`EPERM`, which is ignored so
/// unprivileged namespaces still start.
///
/// # Errors
/// Out-of-range score or an unexpected write failure.
pub fn apply(score: i32) -> io::Result<()> {
    if !(-1000..=1000).contains(&score) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "oom_score_adj must be in -1000..=1000",
        ));
    }
    match std::fs::write("/proc/self/oom_score_adj", score.to_string().as_bytes()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied && !in_initial_userns() => Ok(()),
        Err(e) => Err(e),
    }
}

fn in_initial_userns() -> bool {
    let Ok(raw) = std::fs::read_to_string("/proc/self/uid_map") else {
        return false;
    };
    let mut parts = raw.split_whitespace();
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("0"), Some("0"), Some("4294967295"), None)
    )
}

#[cfg(test)]
mod tests {
    use crate::api::{
        ContainerSpec, Frame, Request, decode_frame, enc_container_spec, encode_frame,
    };
    use crate::codec::Writer;
    use crate::ids::{ContainerId, PodUid};

    #[test]
    fn oom_score_adj_wire_roundtrip_and_none_omission() {
        let base = ContainerSpec {
            id: ContainerId::new("ctr-1"),
            pod_uid: PodUid::new("pod-1"),
            name: "app".into(),
            argv: vec!["/bin/true".into()],
            ..ContainerSpec::default()
        };
        let mut base_bytes = Vec::new();
        enc_container_spec(&mut Writer::new(&mut base_bytes), &base);

        for bad in [-1001, 1001] {
            let mut s = base.clone();
            s.oom_score_adj = Some(bad);
            let mut buf = Vec::new();
            enc_container_spec(&mut Writer::new(&mut buf), &s);
            assert_eq!(buf, base_bytes);
        }

        for score in [-997, 0, 500, 1000] {
            let mut s = base.clone();
            s.stop_signal = Some(3);
            s.oom_score_adj = Some(score);
            let req = Frame::Request {
                req_id: 12,
                req: Request::CreateContainer(Box::new(s)),
            };
            let mut encoded = Vec::new();
            assert!(encode_frame(&mut encoded, &req));
            assert_eq!(decode_frame(&encoded).unwrap(), req);
        }
    }
}
