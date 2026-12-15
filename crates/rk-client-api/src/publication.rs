//! In-process evidence of a single publisher's typed request. This does not
//! cross the network and is independent of the authenticated user, headers
//! and managedFields. The storage operation captures the intended object
//! before dispatching any asynchronous commit work.

use std::any::Any;
use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::sync::Arc;

/// Which internal controller is publishing its effective settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Writer {
    /// Joined-worker settings.
    NodeSettings,
    /// Extension API authentication.
    ExtensionTrust,
    /// Per-namespace cluster CA.
    NamespaceCa,
    /// Bootstrap and steady-state `ClusterRoleBinding/system:node` reconciliation.
    SystemNodeBinding,
}

/// An actual write, never a lookup or an entire reconciliation loop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// No predecessor.
    Create,
    /// The intended object carries the predecessor UID and resourceVersion.
    Update,
}

struct Intent {
    writer: Writer,
    op: Operation,
    target: Arc<dyn Any + Send + Sync>,
}
thread_local! {
    static ACTIVE: RefCell<Option<Arc<Intent>>> = const { RefCell::new(None) };
}

struct Reset(Option<Arc<Intent>>);
impl Drop for Reset {
    fn drop(&mut self) {
        ACTIVE.set(self.0.take());
    }
}

/// Poll just this typed write with its intent. Restore the previous scope on
/// every return (including Pending and unwind), even if the next poll occurs
/// on another thread. A nested publisher shadows its caller.
pub async fn publish<T, F>(writer: Writer, op: Operation, target: &T, write: F) -> F::Output
where
    T: Clone + Send + Sync + 'static,
    F: Future,
{
    let intent = Arc::new(Intent {
        writer,
        op,
        target: Arc::new(target.clone()),
    });
    let mut future = std::pin::pin!(write);
    poll_fn(|cx| {
        let _reset = Reset(ACTIVE.replace(Some(Arc::clone(&intent))));
        future.as_mut().poll(cx)
    })
    .await
}

/// Capture an owned copy of the request intent for a matching storage
/// operation. The caller must check the exact key, predecessor and fields.
/// A mismatch never confers authority to undo a change.
#[must_use]
pub fn capture<T: Send + Sync + 'static>(op: Operation) -> Option<(Writer, Arc<T>)> {
    ACTIVE.with_borrow(|active| {
        let intent = active.as_ref().filter(|i| i.op == op)?;
        Some((intent.writer, Arc::clone(&intent.target).downcast().ok()?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    fn current() -> Option<u8> {
        capture::<u8>(Operation::Create).map(|(_, target)| *target)
    }

    #[test]
    fn scopes_follow_polls_not_threads_and_restore_on_cancel_or_unwind() {
        let outer = publish(Writer::NamespaceCa, Operation::Create, &1u8, async {
            assert_eq!(current(), Some(1));
            assert!(capture::<u8>(Operation::Update).is_none());
            assert!(capture::<u16>(Operation::Create).is_none());
            publish(Writer::NodeSettings, Operation::Create, &2u8, async {
                assert_eq!(current(), Some(2));
            })
            .await;
            assert_eq!(current(), Some(1));
            std::future::pending::<()>().await;
        });
        let mut cx = Context::from_waker(Waker::noop());
        let mut pending = Box::pin(outer);
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        assert_eq!(current(), None);
        let other = publish(Writer::ExtensionTrust, Operation::Create, &3u8, async {
            assert_eq!(current(), Some(3));
        });
        assert_eq!(Box::pin(other).as_mut().poll(&mut cx), Poll::Ready(()));
        drop(pending);
        assert_eq!(current(), None);
        let panic = std::panic::catch_unwind(|| {
            let mut cx = Context::from_waker(Waker::noop());
            let fut = publish(Writer::NamespaceCa, Operation::Create, &4u8, async {
                assert_eq!(current(), Some(4));
                panic!("synthetic unwind");
            });
            let _result = Box::pin(fut).as_mut().poll(&mut cx);
        });
        assert!(panic.is_err());
        assert_eq!(current(), None);
    }
}
