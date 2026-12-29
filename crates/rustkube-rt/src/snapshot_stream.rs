//! Snapshot and list streaming: splits items into frames that each fit
//! [`crate::api::MAX_FRAME`], encoding them one at a time through one scratch buffer.

use crate::api::{self, ContainerStatus, Frame, Response, SandboxStatus};

/// Items per list frame before size-based splitting.
const LIST_CHUNK: usize = 64;

/// Splits `items` into encoded frames that each fit `MAX_FRAME` at protocol `version`,
/// reusing `scratch` and calling `emit` with each ready frame. Stops early and returns
/// `false` as soon as `emit` returns `false`.
fn stream_chunk_frames_version<T: Clone>(
    version: u8,
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    scratch: &mut Vec<u8>,
    mut emit: impl FnMut(&mut Vec<u8>) -> bool,
) -> bool {
    if items.is_empty() {
        api::encode_frame_version(
            scratch,
            version,
            &Frame::Response {
                req_id,
                resp: mk(Vec::new(), true),
            },
        );
        return emit(scratch);
    }
    let mut rest = items;
    while !rest.is_empty() {
        let mut n = rest.len().min(LIST_CHUNK);
        loop {
            let (head, tail) = rest.split_at(n);
            let resp = mk(head.to_vec(), tail.is_empty());
            api::encode_frame_version(scratch, version, &Frame::Response { req_id, resp });
            if scratch.len() <= api::MAX_FRAME || n == 1 {
                if !emit(scratch) {
                    return false;
                }
                rest = tail;
                break;
            }
            n /= 2;
        }
    }
    true
}

#[derive(Clone, Copy)]
pub(super) struct SnapshotStream {
    pub(super) version: u8,
    pub(super) req_id: u32,
    pub(super) v2: bool,
    pub(super) head_seq: u64,
}

/// Streams a complete snapshot (`SnapshotChunk`/`SnapshotChunkV2` + `SnapshotEnd`)
/// into `scratch`, reusing that single buffer across frames and releasing oversized
/// capacity on return. Stops early as soon as `emit` returns `false`.
pub(super) fn stream_snapshot_frames(
    meta: SnapshotStream,
    sb: &[SandboxStatus],
    cs: &[ContainerStatus],
    scratch: &mut Vec<u8>,
    mut emit: impl FnMut(&[u8]) -> bool,
) -> bool {
    let mk_sb = |sandboxes: Vec<SandboxStatus>, _| {
        if meta.v2 {
            Response::SnapshotChunkV2 {
                sandboxes,
                containers: Vec::new(),
            }
        } else {
            Response::SnapshotChunk {
                sandboxes,
                containers: Vec::new(),
            }
        }
    };
    let mk_cs = |containers: Vec<ContainerStatus>, _| {
        if meta.v2 {
            Response::SnapshotChunkV2 {
                sandboxes: Vec::new(),
                containers,
            }
        } else {
            Response::SnapshotChunk {
                sandboxes: Vec::new(),
                containers,
            }
        }
    };
    let mut ok =
        stream_chunk_frames_version(meta.version, meta.req_id, sb, &mk_sb, scratch, |buf| {
            emit(buf.as_slice())
        });
    if ok && !cs.is_empty() {
        ok = stream_chunk_frames_version(meta.version, meta.req_id, cs, &mk_cs, scratch, |buf| {
            emit(buf.as_slice())
        });
    }
    if ok {
        api::encode_frame_version(
            scratch,
            meta.version,
            &Frame::Response {
                req_id: meta.req_id,
                resp: Response::SnapshotEnd {
                    head_seq: meta.head_seq,
                },
            },
        );
        ok = emit(scratch.as_slice());
    }
    crate::rt::reset_scratch(scratch);
    ok
}

/// Splits `items` into frames that each encode within `MAX_FRAME` at [`api::API_VERSION`];
/// `mk(chunk, last)`.
pub fn chunk_frames<T: Clone>(
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    out: &mut Vec<Vec<u8>>,
) {
    chunk_frames_version(api::API_VERSION, req_id, items, mk, out);
}

/// Splits `items` into frames that each encode within `MAX_FRAME` at protocol `version`;
/// `mk(chunk, last)`.
pub fn chunk_frames_version<T: Clone>(
    version: u8,
    req_id: u32,
    items: &[T],
    mk: &dyn Fn(Vec<T>, bool) -> Response,
    out: &mut Vec<Vec<u8>>,
) {
    let mut scratch = Vec::new();
    let _ = stream_chunk_frames_version(version, req_id, items, mk, &mut scratch, |buf| {
        out.push(std::mem::take(buf));
        true
    });
}

#[cfg(test)]
#[path = "snapshot_stream_tests.rs"]
mod tests;
