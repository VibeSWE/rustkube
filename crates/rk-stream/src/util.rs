//! Runtime-free future combinators (the library never spawns or depends on `tokio::rt`).

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;

use crate::error::Result;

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
