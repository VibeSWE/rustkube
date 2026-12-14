//! RC16FC-07-R9: tests of this release's cleanup internals (rate limit,
//! cost at scale) that [`super::udp_r9`]'s scenarios leave out so that they
//! also compile against an earlier cleanup design.

#![allow(clippy::panic, clippy::unwrap_used)]

use std::time::Duration;

use rk_proxy_nft::{UDP_RECONCILE_MIN_INTERVAL, UdpStaleFilter};

use super::udp_r9::{READY, flow, flow_from, fresh, state, svc};
use super::udp_r9_shim as shim;
use super::*;

/// Cleanups run at least [`UDP_RECONCILE_MIN_INTERVAL`] (upstream's 1 s
/// `minSyncPeriod`, `nftables/proxier.go:302`) apart. A trigger inside that
/// window is not lost: the cleanup stays due (the controller keeps
/// reconciling while it is) and runs on the first sync after the window.
#[test]
fn r9_cleanups_are_rate_limited_and_a_skipped_one_stays_due() {
    assert_eq!(UDP_RECONCILE_MIN_INTERVAL, Duration::from_secs(1));
    let svcs = [svc("dns", "10.96.95.1", 0, None)];
    let (a, b) = ("10.244.95.1", "10.244.95.2");
    let (st_a, st_b) = (
        state(&svcs, &[("dns", &[(a, READY)])]),
        state(&svcs, &[("dns", &[(b, READY)])]),
    );
    let fa = flow(("10.96.95.1", 53), (a, 5353));
    let cleaner = shim::cleaner();
    cleaner.set_min_reconcile_interval(UDP_RECONCILE_MIN_INTERVAL);
    let mut applier = fresh(&cleaner);
    applier.sync_full(&st_a).unwrap();
    assert_eq!(shim::dumps(&cleaner).len(), 1, "the start-up cleanup");
    cleaner.insert_entry(fa);

    cleaner.advance_clock(Duration::from_millis(900));
    applier.apply_diff(&diff(&st_a, &st_b), &st_b).unwrap();
    assert_eq!(shim::dumps(&cleaner).len(), 1, "inside the window: skipped");
    assert!(applier.has_pending_udp_evictions(), "and still due");
    assert_eq!(cleaner.entries(), vec![fa]);

    cleaner.advance_clock(Duration::from_millis(100));
    applier.apply_diff(&diff(&st_b, &st_b), &st_b).unwrap();
    assert_eq!(shim::dumps(&cleaner).len(), 2);
    assert!(!applier.has_pending_udp_evictions());
    assert!(cleaner.entries().is_empty());
}

/// RC16FC-07-R9 cost of one cleanup at scale: a UDP NodePort Service with
/// 1,000 ready endpoints (ten slices) and 100,000 UDP entries (half live
/// flows to endpoints, a quarter to non-endpoints, a quarter elsewhere).
/// Prints the compile (digest included), filter build, judging and
/// whole-first-sync times; run it with `--release --run-ignored only`.
#[test]
#[ignore = "perf measurement: run with --release"]
fn r9_perf_100k_entries_1k_endpoints() {
    use std::time::Instant;

    let ips: Vec<String> = (0..1_000)
        .map(|i| format!("10.244.{}.{}", i / 250, i % 250 + 1))
        .collect();
    let cfg = ProxyConfig::for_node("node-a");
    let slices: Vec<EndpointSlice> = ips
        .chunks(100)
        .enumerate()
        .map(|(n, chunk)| {
            let flat: Vec<(&str, bool, bool, bool)> = chunk
                .iter()
                .map(|ip| (ip.as_str(), true, true, false))
                .collect();
            let mut slice = rc16fc07_eps("dns", "UDP", 5353, &flat);
            slice.metadata.name = format!("dns-{n}");
            slice
        })
        .collect();
    let services = [svc("dns", "10.96.40.1", 30_053, None)];

    let t = Instant::now();
    let st = ProxyState::from_snapshots(&cfg, &services, &slices);
    let compile = t.elapsed();
    assert_ne!(st.udp_slices.v4, 0);

    let t = Instant::now();
    let filter = UdpStaleFilter::for_state(&st).for_family(false);
    let build = t.elapsed();

    let mut entries = Vec::with_capacity(100_000);
    let mut expected_stale = 0usize;
    for i in 0..100_000u32 {
        let port = u16::try_from(1_024 + i % 60_000).unwrap();
        let src = format!("198.18.{}.{}", (i >> 8) & 0xff, i & 0xff);
        let ep = ips.get(usize::try_from(i).unwrap() % ips.len()).unwrap();
        let e = match i % 4 {
            0 | 1 => flow_from((&src, port), ("10.96.40.1", 53), (ep, 5353)),
            2 => {
                expected_stale += 1;
                flow_from((&src, port), ("10.96.40.1", 53), ("10.0.0.5", 5353))
            }
            _ => flow_from((&src, port), ("198.51.100.77", 53), ("10.0.0.5", 5353)),
        };
        entries.push(e);
    }

    let t = Instant::now();
    let stale = entries.iter().filter(|e| filter.is_stale(e)).count();
    let judge = t.elapsed();
    assert_eq!(stale, expected_stale);

    let cleaner = shim::cleaner();
    for e in &entries {
        cleaner.insert_entry(*e);
    }
    let t = Instant::now();
    fresh(&cleaner).sync_full(&st).unwrap();
    let first_sync = t.elapsed();
    assert_eq!(cleaner.entries().len(), entries.len() - expected_stale);
    assert_eq!(shim::dumps(&cleaner), vec![false], "one dump");

    eprintln!(
        "R9_PERF compile_with_digest={compile:?} filter_build={build:?} \
         judge_100k={judge:?} first_sync_fake_ct={first_sync:?} stale={stale}"
    );
}
