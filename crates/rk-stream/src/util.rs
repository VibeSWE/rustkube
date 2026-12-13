//! Runtime-free future combinators (the library never spawns or depends on `tokio::rt`).

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

use bytes::BytesMut;

use crate::error::Result;

/// Capacity threshold above which an empty reused `BytesMut` is dropped instead
/// of pinned for the connection's life (`AGENTS.md` §3(4)).
pub(crate) const MAX_RETAINED_BUF: usize = 64 * 1024;

/// Releases an empty `BytesMut` whose capacity grew past [`MAX_RETAINED_BUF`],
/// while keeping smaller buffers warm and reclaiming their prefix when unique.
pub(crate) fn shrink_if_empty_and_large(buf: &mut BytesMut) {
    if !buf.is_empty() {
        return;
    }
    // Probe past `MAX_RETAINED_BUF` so a partially-advanced unique buffer
    // reclaims its consumed prefix and reveals its true backing capacity.
    if buf.try_reclaim(MAX_RETAINED_BUF + 1)
        || !buf.try_reclaim(1)
        || buf.capacity() > MAX_RETAINED_BUF
    {
        *buf = BytesMut::new();
    }
}

/// Run two fallible futures concurrently; the first error wins, otherwise both complete.
pub(crate) async fn join2<A, B>(a: A, b: B) -> Result<()>
where
    A: Future<Output = Result<()>>,
    B: Future<Output = Result<()>>,
{
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut a_done, mut b_done) = (false, false);
    poll_fn(|cx| {
        if !a_done {
            if let Poll::Ready(res) = a.as_mut().poll(cx) {
                res?;
                a_done = true;
            }
        }
        if !b_done {
            if let Poll::Ready(res) = b.as_mut().poll(cx) {
                res?;
                b_done = true;
            }
        }
        if a_done && b_done {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Like [`join2`], except that an error from `a` does not cancel `b`: `b` is driven to
/// completion first (e.g. so a writer can flush the Close frame a failing reader queued
/// for it), then `a`'s error is returned. An error from `b` still wins at once — unless
/// `a` already failed, in which case `a`'s error (the root cause) is reported.
pub(crate) async fn join2_drain<A, B>(a: A, b: B) -> Result<()>
where
    A: Future<Output = Result<()>>,
    B: Future<Output = Result<()>>,
{
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut a_done, mut b_done) = (false, false);
    let mut a_err = None;
    poll_fn(|cx| {
        if !a_done {
            if let Poll::Ready(res) = a.as_mut().poll(cx) {
                a_done = true;
                a_err = res.err();
            }
        }
        if !b_done {
            if let Poll::Ready(res) = b.as_mut().poll(cx) {
                b_done = true;
                if let Err(err) = res {
                    return Poll::Ready(Err(a_err.take().unwrap_or(err)));
                }
            }
        }
        if a_done && b_done {
            Poll::Ready(a_err.take().map_or(Ok(()), Err))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Drive `primary` to completion while also polling `secondary`, whose outcome is
/// ignored; `secondary` is dropped (cancelled) when `primary` finishes.
pub(crate) async fn until_primary<P, S>(primary: P, secondary: S) -> Result<()>
where
    P: Future<Output = Result<()>>,
    S: Future<Output = Result<()>>,
{
    let mut primary = pin!(primary);
    let mut secondary = pin!(secondary);
    let mut secondary_done = false;
    poll_fn(|cx| {
        if let Poll::Ready(res) = primary.as_mut().poll(cx) {
            return Poll::Ready(res);
        }
        if !secondary_done && secondary.as_mut().poll(cx).is_ready() {
            secondary_done = true;
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;

    #[test]
    fn shrink_if_empty_and_large_releases_large_and_keeps_small_warm() {
        // Large empty buffer after clear() is dropped.
        let mut large = BytesMut::with_capacity(MAX_RETAINED_BUF + 1024);
        large.extend_from_slice(&vec![1u8; MAX_RETAINED_BUF + 512]);
        large.clear();
        shrink_if_empty_and_large(&mut large);
        assert_eq!(large.capacity(), 0);

        // Large buffer drained via advance() (where visible capacity hits 0) is dropped.
        let mut advanced = BytesMut::with_capacity(MAX_RETAINED_BUF + 4096);
        advanced.extend_from_slice(&vec![2u8; MAX_RETAINED_BUF + 2048]);
        advanced.advance(MAX_RETAINED_BUF + 2048);
        assert!(advanced.is_empty());
        shrink_if_empty_and_large(&mut advanced);
        assert_eq!(advanced.capacity(), 0);

        // Large buffer partially advanced then cleared still reveals backing size and drops.
        let mut partial = BytesMut::with_capacity(MAX_RETAINED_BUF * 2);
        partial.extend_from_slice(&vec![3u8; MAX_RETAINED_BUF * 2]);
        partial.advance(MAX_RETAINED_BUF + 4096);
        partial.clear();
        shrink_if_empty_and_large(&mut partial);
        assert_eq!(partial.capacity(), 0);

        // Large buffer emptied via split_to() releases its handle immediately.
        let mut split_src = BytesMut::with_capacity(MAX_RETAINED_BUF + 4096);
        split_src.extend_from_slice(&vec![4u8; MAX_RETAINED_BUF + 4096]);
        let held = split_src.split_to(MAX_RETAINED_BUF + 4096).freeze();
        shrink_if_empty_and_large(&mut split_src);
        assert_eq!(split_src.capacity(), 0);
        drop(held);

        // Non-empty large buffer is left untouched.
        let mut busy = BytesMut::with_capacity(MAX_RETAINED_BUF + 1024);
        busy.extend_from_slice(b"keep");
        let cap = busy.capacity();
        shrink_if_empty_and_large(&mut busy);
        assert_eq!(&busy[..], b"keep");
        assert_eq!(busy.capacity(), cap);

        // Small buffer stays warm and reclaims its prefix after full advance().
        let mut small = BytesMut::with_capacity(8 * 1024);
        small.extend_from_slice(&[5u8; 8 * 1024]);
        small.advance(8 * 1024);
        shrink_if_empty_and_large(&mut small);
        assert!(small.capacity() >= 8 * 1024);
        assert!(small.capacity() <= MAX_RETAINED_BUF);
    }
}
