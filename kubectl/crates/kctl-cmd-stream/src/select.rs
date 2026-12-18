//! Minimal pinned future selectors used to avoid extra crate features.

use std::future::Future;
use std::pin::pin;
use std::task::Poll;

/// Result of awaiting the first ready future in [`select2`].
pub(crate) enum Select2<A, B> {
    /// The first future completed.
    First(A),
    /// The second future completed.
    Second(B),
}

/// Polls two futures concurrently until one completes.
pub(crate) async fn select2<F1, F2>(first: F1, second: F2) -> Select2<F1::Output, F2::Output>
where
    F1: Future,
    F2: Future,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(value) = first.as_mut().poll(cx) {
            return Poll::Ready(Select2::First(value));
        }
        if let Poll::Ready(value) = second.as_mut().poll(cx) {
            return Poll::Ready(Select2::Second(value));
        }
        Poll::Pending
    })
    .await
}

/// Result of awaiting the first ready future in [`select3`].
pub(crate) enum Select3<A, B, C> {
    /// The first future completed.
    First(A),
    /// The second future completed.
    Second(B),
    /// The third future completed.
    Third(C),
}

/// Polls three futures concurrently until one completes.
pub(crate) async fn select3<F1, F2, F3>(
    first: F1,
    second: F2,
    third: F3,
) -> Select3<F1::Output, F2::Output, F3::Output>
where
    F1: Future,
    F2: Future,
    F3: Future,
{
    let mut first = pin!(first);
    let mut second = pin!(second);
    let mut third = pin!(third);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(value) = first.as_mut().poll(cx) {
            return Poll::Ready(Select3::First(value));
        }
        if let Poll::Ready(value) = second.as_mut().poll(cx) {
            return Poll::Ready(Select3::Second(value));
        }
        if let Poll::Ready(value) = third.as_mut().poll(cx) {
            return Poll::Ready(Select3::Third(value));
        }
        Poll::Pending
    })
    .await
}
