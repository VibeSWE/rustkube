use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::*;

#[test]
fn the_request_timeout_is_the_query_parameter_below_the_maximum() {
    let t = |raw| request_timeout(raw).unwrap();
    assert_eq!(t(""), REQUEST_TIMEOUT);
    assert_eq!(t("1.5s"), Duration::from_millis(1500));
    assert_eq!(t("0s"), REQUEST_TIMEOUT, "0: no user timeout");
    assert_eq!(t("0"), REQUEST_TIMEOUT, "Go accepts a bare 0");
    assert_eq!(t("-1s"), REQUEST_TIMEOUT);
    assert_eq!(t("2m"), REQUEST_TIMEOUT, "above the maximum");
}

/// R9-07: a refused `timeout` carries Go's own `time.ParseDuration`
/// diagnostic (`time/format.go`).
#[test]
fn a_malformed_timeout_keeps_gos_diagnostic() {
    let msg = |raw| {
        let e = request_timeout(raw).unwrap_err();
        assert_eq!(e.code(), 400, "{raw}");
        e.message().to_owned()
    };
    let p = "invalid timeout specified in the request URL - ";
    assert_eq!(msg("x"), format!(r#"{p}time: invalid duration "x""#));
    assert_eq!(
        msg("1"),
        format!(r#"{p}time: missing unit in duration "1""#)
    );
    assert_eq!(
        msg("1xyz"),
        format!(r#"{p}time: unknown unit "xyz" in duration "1xyz""#)
    );
    assert_eq!(
        msg("1s2"),
        format!(r#"{p}time: missing unit in duration "1s2""#)
    );
    assert_eq!(msg("."), format!(r#"{p}time: invalid duration ".""#));
    assert_eq!(msg("-"), format!(r#"{p}time: invalid duration "-""#));
    assert_eq!(
        msg("9999999999999999999h"),
        format!(r#"{p}time: invalid duration "9999999999999999999h""#)
    );
    assert_eq!(
        msg("3000000h1xyz"),
        format!(r#"{p}time: invalid duration "3000000h1xyz""#),
        "Go stops at the overflow before the unknown unit"
    );
    assert_eq!(
        msg("1\u{e9}s"),
        format!(r#"{p}time: unknown unit "\xc3\xa9s" in duration "1\xc3\xa9s""#)
    );
}

#[tokio::test]
async fn the_deadline_abandons_a_request_that_wrote_nothing() {
    let started = Instant::now();
    let out: ApiResult<()> = run(started + Duration::from_millis(50), true, async {
        tokio::time::sleep(Duration::from_secs(30)).await;
        Ok(())
    })
    .await;
    assert_eq!(out.unwrap_err().code(), 504);
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// R9-03 (scope level): a write that settled (a lost compare-and-swap)
/// leaves nothing in flight; a stalled read after it is dropped at the
/// deadline.
#[tokio::test]
async fn a_settled_write_does_not_keep_a_stalled_request() {
    let started = Instant::now();
    let out: ApiResult<()> = run(started + Duration::from_millis(100), true, async {
        drop(begin_write()?);
        tokio::time::sleep(Duration::from_secs(30)).await;
        Ok(())
    })
    .await;
    assert_eq!(out.unwrap_err().code(), 504);
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[tokio::test]
async fn a_submitted_mutation_settles_and_later_ones_are_refused() {
    let done = Arc::new(AtomicBool::new(false));
    let d = Arc::clone(&done);
    let started = Instant::now();
    let out: ApiResult<()> = run(started + Duration::from_millis(50), true, async move {
        {
            let _submitting = begin_write()?;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        d.store(true, Ordering::SeqCst);
        assert!(expired());
        assert_eq!(begin_write().unwrap_err().code(), 504, "no later write");
        // Nothing in flight any more: the rest is dropped.
        tokio::time::sleep(Duration::from_secs(30)).await;
        Ok(())
    })
    .await;
    assert!(done.load(Ordering::SeqCst), "the submitted work settled");
    assert_eq!(out.unwrap_err().code(), 504);
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// R9-03/R9-04 (scope level): the listener answers AT the deadline while
/// a commit is in flight; the detached handler settles the commit and
/// runs the follow-up it owes, whose write starts after the deadline,
/// while a new mutation is refused.
#[tokio::test]
async fn a_detached_request_answers_at_the_deadline_and_settles_its_debt() {
    let steps = Arc::new(AtomicU32::new(0));
    let s = Arc::clone(&steps);
    let received = Received {
        deadline: Some((Instant::now() + Duration::from_millis(100), true, true)),
    };
    let started = Instant::now();
    let handler = async move {
        {
            let _submitting = begin_write().map_err(|e| e.code())?;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        s.fetch_add(1, Ordering::SeqCst);
        owed(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(expired());
            drop(begin_write().expect("an owed write starts after the deadline"));
        })
        .await;
        s.fetch_add(1, Ordering::SeqCst);
        assert_eq!(begin_write().map(drop).unwrap_err().code(), 504);
        s.fetch_add(1, Ordering::SeqCst);
        Ok::<u16, u16>(200)
    };
    let out = received.serve_detached(handler, |e| Err(e.code())).await;
    assert_eq!(out, Err(504));
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        steps.load(Ordering::SeqCst),
        0,
        "answered before the commit"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        steps.load(Ordering::SeqCst),
        3,
        "the detached handler settled"
    );
}

/// R9-01 (scope level): inside a listener's receipt scope the handler's
/// own bound only tightens the receipt deadline, never extends it.
#[tokio::test]
async fn the_handler_bound_tightens_the_receipt_deadline() {
    let target = "/api/v1/namespaces/d/configmaps/c?timeout=100ms";
    let received = Received::at(Method::Delete, target).unwrap();
    assert!(received.is_bounded());
    let started = Instant::now();
    let late = received
        .serve(
            async {
                tokio::time::sleep(Duration::from_millis(80)).await;
                // A handler entered late gets no fresh budget.
                let bound = Bound::of_test(true).start("100ms").unwrap();
                bound
                    .run(|| async {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        Ok::<_, ApiError>(200)
                    })
                    .await
            },
            Err,
        )
        .await;
    assert_eq!(late.unwrap_err().code(), 504);
    let took = started.elapsed();
    assert!(took < Duration::from_millis(150), "{took:?}");

    let long = Received::at(Method::Get, "/api/v1/namespaces/d/pods/p/log?timeout=1ms").unwrap();
    assert!(!long.is_bounded(), "long-running");
    let bad = Received::at(Method::Get, "/api/v1/pods?timeout=1").unwrap_err();
    assert_eq!(bad.code(), 400);
    assert!(
        bad.message().contains(r#"missing unit in duration "1""#),
        "{bad}"
    );
}

/// R9-05 (scope level): a spawned write checks the deadline it was given.
#[tokio::test]
async fn a_spawned_write_checks_its_deadline_unless_owed() {
    assert!(
        submit_deadline().is_none() && !passed(None),
        "outside a request"
    );
    let checked = Arc::new(AtomicBool::new(false));
    let c = Arc::clone(&checked);
    let out: ApiResult<()> = run(
        Instant::now() + Duration::from_millis(20),
        true,
        async move {
            // In flight: driven past the deadline.
            let _submitting = begin_write()?;
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(passed(submit_deadline()));
            let owed_deadline = owed(async { submit_deadline() }).await;
            assert!(owed_deadline.is_none(), "an owed write is exempt");
            c.store(true, Ordering::SeqCst);
            Ok(())
        },
    )
    .await;
    assert_eq!(out.unwrap_err().code(), 504);
    assert!(checked.load(Ordering::SeqCst));
}

/// The handler bound tightens a longer receipt deadline (34 s cap from
/// entering the handler, here a 100 ms user timeout under the default).
#[tokio::test]
async fn a_shorter_handler_bound_tightens_the_scope() {
    let received = Received::at(Method::Get, "/api/v1/namespaces/d/configmaps/c").unwrap();
    let started = Instant::now();
    let out = received
        .serve(
            async {
                let bound = Bound::of_test(true).start("100ms").unwrap();
                bound
                    .run(|| async {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        Ok::<_, ApiError>(200)
                    })
                    .await
            },
            Err,
        )
        .await;
    let e = out.unwrap_err();
    assert_eq!(e.code(), 504);
    assert!(
        e.message().contains("allotted timeout"),
        "the receipt class: {e}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn calls_are_bounded_by_the_request_deadline() {
    let far = Instant::now() + Duration::from_secs(600);
    assert_eq!(bound(far), far, "outside a request");
    let near = Instant::now() + Duration::from_secs(5);
    let out = run(near, false, async move { Ok(bound(far)) }).await;
    assert_eq!(out.unwrap(), near);
    assert!(deadline().is_none() && begin_write().is_ok() && check().is_ok());
}

impl Bound {
    /// A write handler's bound (tests).
    const fn of_test(upper: bool) -> Self {
        Self::Deadline {
            finisher: true,
            upper,
        }
    }
}

#[tokio::test]
async fn local_handler_only_caps_single_writes() {
    let path = "/api/v1/namespaces/d/configmaps";
    let item = format!("{path}/c");
    for (method, target, capped) in [
        (Method::Post, path, true),
        (Method::Put, item.as_str(), true),
        (Method::Patch, item.as_str(), true),
        (Method::Delete, item.as_str(), true),
        (Method::Delete, path, false),
        (Method::Get, item.as_str(), false),
    ] {
        let receipt = Received::at(method, target).unwrap();
        receipt
            .serve(
                async {
                    let parent = deadline().unwrap();
                    let start = Instant::now();
                    Received::enter_local_handler();
                    let local = deadline().unwrap();
                    if capped {
                        assert!(
                            local < parent
                                && local >= start + UPPER_BOUND
                                && local <= Instant::now() + UPPER_BOUND
                        );
                    } else {
                        assert_eq!(local, parent);
                    }
                },
                |err| panic!("{err}"),
            )
            .await;
    }
    let mixed = format!("{item}?timeout=bad&propagationPolicy=");
    assert_eq!(
        Received::at(Method::Delete, &mixed).unwrap_err().code(),
        400
    );
    let watch = format!("{path}?watch=true&timeout=bad&limit=bad");
    assert!(!Received::at(Method::Get, &watch).unwrap().is_bounded());
}

#[test]
fn invalid_first_timeout_bytes_fail_at_receipt() {
    let target =
        "/apis/wardle.example.com/v1alpha1/namespaces/default/flunders/slow?timeout=%FF&timeout=1s";
    let err = Received::at(Method::Get, target).unwrap_err();
    assert_eq!(err.code(), 400);
    assert!(
        err.message()
            .contains("invalid timeout specified in the request URL"),
        "{err}"
    );
}

#[test]
fn receipt_keeps_timeout_precedence_and_exemptions() {
    let pods = "/api/v1/namespaces/default/pods";
    for query in [
        "timeout=2s&timeout=%FF",
        "timeout=%zz&time%6Fut=2s",
        "limit=%FF&timeout=2s",
        "timeout=2s&labelSelector=%FF",
    ] {
        let before = Instant::now();
        let received = Received::at(Method::Get, &format!("{pods}?{query}")).unwrap();
        let (at, _, _) = received.deadline.unwrap();
        let d = Duration::from_secs(2);
        assert!(at >= before + d && at <= Instant::now() + d, "{query}");
    }
    for target in [
        format!("{pods}?watch=true&timeout=%FF"),
        format!("{pods}/p/log?timeout=%FF"),
        format!("{pods}/p/proxy/x?timeout=%FF"),
        "/debug/pprof/heap?timeout=%FF".to_owned(),
    ] {
        assert!(
            !Received::at(Method::Get, &target).unwrap().is_bounded(),
            "{target}"
        );
    }
}
