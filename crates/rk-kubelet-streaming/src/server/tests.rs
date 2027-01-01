use super::*;

/// A backend whose container `app` restarts (a new ID under the same name)
/// whenever `current` is changed; it records where TTY execs started.
struct Restarting {
    current: std::sync::Mutex<String>,
    started_in: std::sync::Mutex<Vec<String>>,
}

fn refused<T: Send + 'static>() -> BoxFuture<'static, Result<T, BackendError>> {
    Box::pin(core::future::ready(Err(BackendError::internal("not used"))))
}

impl StreamingBackend for Restarting {
    fn exec<'a>(
        &'a self,
        _: &'a ContainerRef,
        _: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        refused()
    }

    fn defers_tty_exec(&self) -> bool {
        true
    }

    fn check_exec<'a>(
        &'a self,
        _: &'a ContainerRef,
        _: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<PreparedExec, BackendError>> {
        let id = self.current.lock().expect("current").clone();
        Box::pin(core::future::ready(Ok(PreparedExec::bound(id))))
    }

    fn exec_tty<'a>(
        &'a self,
        _: &'a ContainerRef,
        _: &'a StreamRequest,
        prepared: PreparedExec,
        _: Option<crate::backend::TerminalSize>,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        let current = self.current.lock().expect("current").clone();
        if prepared.container_id() != Some(current.as_str()) {
            return Box::pin(core::future::ready(Err(BackendError::bad_request(
                "container restarted after the exec was validated",
            ))));
        }
        self.started_in.lock().expect("started").push(current);
        Box::pin(core::future::ready(Ok(ProcessIo {
            stdio: crate::backend::ProcessStdio::Pipes {
                stdin: None,
                stdout: None,
                stderr: None,
            },
            exit: Box::pin(async { Ok(0) }),
            detach_on_stdin_close: false,
        })))
    }

    fn attach<'a>(
        &'a self,
        _: &'a ContainerRef,
        _: &'a StreamRequest,
    ) -> BoxFuture<'a, Result<ProcessIo, BackendError>> {
        refused()
    }

    fn dial<'a>(
        &'a self,
        _: &'a PodRef,
        _: u16,
    ) -> BoxFuture<'a, Result<std::os::fd::OwnedFd, BackendError>> {
        refused()
    }

    fn log_target(
        &self,
        _: &ContainerRef,
        _: bool,
    ) -> Result<crate::backend::ConfinedLogTarget, BackendError> {
        Err(BackendError::internal("not used"))
    }
}

/// Rule 3: the deferred TTY start carries the container instance
/// `check_exec` validated before the upgrade (upstream `GetExec` binds the
/// container ID): a restart between the upgrade and the first resize fails
/// the start (a `Failure` status, see `exec::tests`) instead of running the
/// command in the replacement.
#[tokio::test(flavor = "current_thread")]
async fn deferred_tty_exec_is_bound_to_the_container_validated_before_the_upgrade() {
    let be = Arc::new(Restarting {
        current: std::sync::Mutex::new("c-0".to_owned()),
        started_in: std::sync::Mutex::new(Vec::new()),
    });
    let cloned = Arc::clone(&be);
    let backend: Arc<dyn StreamingBackend> = cloned;
    let target = ContainerRef {
        pod: PodRef {
            namespace: "default".to_owned(),
            name: "web".to_owned(),
            uid: None,
        },
        container: "app".to_owned(),
    };
    let req = StreamRequest {
        tty: true,
        stdin: true,
        stdout: true,
        ..StreamRequest::default()
    };
    let size = Some(crate::backend::TerminalSize {
        width: 80,
        height: 24,
    });
    let open = |target: ContainerRef| {
        let (backend, req) = (Arc::clone(&backend), req.clone());
        async move {
            match open_proc_source(&backend, target, &req, true).await {
                Ok(exec::ProcSource::AwaitTtySize(start)) => start,
                Ok(exec::ProcSource::Ready(_)) => panic!("a TTY exec must be deferred"),
                Err(e) => panic!("pre-upgrade validation: {e}"),
            }
        }
    };

    let start = open(target.clone()).await;
    *be.current.lock().expect("current") = "c-1".to_owned(); // restarted
    let e = start(size)
        .await
        .expect_err("never runs in the replacement");
    assert!(e.to_string().contains("restarted"), "{e}");
    assert!(be.started_in.lock().expect("started").is_empty());

    let start = open(target).await;
    drop(start(size).await.expect("bound to the current instance"));
    assert_eq!(*be.started_in.lock().expect("started"), ["c-1"]);
}

#[tokio::test(flavor = "current_thread")]
async fn task_tracker_abort_before_first_poll_completes_wait() {
    let tracker = Arc::new(TaskTracker::new());
    tracker.spawn(std::future::pending::<()>());
    // Abort immediately WITHOUT yielding so the spawned future is never polled.
    tracker.abort_all();
    tokio::time::timeout(Duration::from_secs(1), tracker.wait())
        .await
        .expect("TaskTracker::wait hung after aborting an unpolled task");
}

#[test]
fn accept_err_backoff_grows_bounded_and_caps_at_max() {
    let mut cur = ACCEPT_ERR_BACKOFF_INITIAL;
    let expected = [
        Duration::from_millis(10),
        Duration::from_millis(20),
        Duration::from_millis(40),
        Duration::from_millis(80),
        Duration::from_millis(160),
        ACCEPT_ERR_BACKOFF_MAX,
        ACCEPT_ERR_BACKOFF_MAX,
    ];
    for want in expected {
        cur = next_accept_err_backoff(cur);
        assert_eq!(cur, want);
    }
}
