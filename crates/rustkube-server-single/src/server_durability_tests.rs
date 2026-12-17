use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::AbortOnDrop;

#[tokio::test]
async fn abort_on_drop_cancels_driver_on_early_return_and_timeout() {
    struct MarkDropped(Arc<AtomicBool>);
    impl Drop for MarkDropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn fail_early(sentinel: MarkDropped) -> Result<(), &'static str> {
        let _guard = AbortOnDrop(tokio::spawn(async move {
            let _keep = sentinel;
            std::future::pending::<()>().await;
        }));
        Err("simulated send_request error")?;
        Ok(())
    }

    // Case 1: early `?` error drops the guard and aborts the spawned driver
    // (even if aborted before its first poll).
    let dropped_early = Arc::new(AtomicBool::new(false));
    let sentinel = MarkDropped(Arc::clone(&dropped_early));
    assert!(fail_early(sentinel).is_err());
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        dropped_early.load(Ordering::SeqCst),
        "driver task must be aborted on early error return"
    );

    // Case 2: caller timeout cancels the enclosing future and aborts the driver.
    let dropped_timeout = Arc::new(AtomicBool::new(false));
    let sentinel = MarkDropped(Arc::clone(&dropped_timeout));
    let res = tokio::time::timeout(Duration::from_millis(25), async move {
        let _guard = AbortOnDrop(tokio::spawn(async move {
            let _keep = sentinel;
            std::future::pending::<()>().await;
        }));
        std::future::pending::<()>().await;
    })
    .await;
    assert!(res.is_err(), "outer future should time out");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        dropped_timeout.load(Ordering::SeqCst),
        "driver task must be aborted when enclosing future times out"
    );
}
