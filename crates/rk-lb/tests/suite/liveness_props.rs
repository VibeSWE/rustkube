//! Property tests of lease liveness: only marker CHANGES on the observer's
//! clock count, so any lease timestamps (any clock skew) give the same
//! verdicts.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use proptest::prelude::*;
use rk_lb::Liveness;

#[derive(Clone, Debug)]
struct Step {
    node: u8,
    marker: u8,
    advance_ms: u64,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    proptest::collection::vec(
        (0u8..4, 0u8..3, 0u64..6000).prop_map(|(node, marker, advance_ms)| Step {
            node,
            marker,
            advance_ms,
        }),
        1..60,
    )
}

proptest! {
    #[test]
    fn alive_iff_the_marker_changed_within_the_timeout(steps in steps(), timeout_ms in 1000u64..10_000, skew in any::<u64>()) {
        let timeout = Duration::from_millis(timeout_ms);
        let t0 = Instant::now();
        let mut now = t0;
        let mut live = Liveness::new(timeout);
        // The same history with every marker rewritten (a skewed clock or
        // another spelling of renewTime): verdicts must not change.
        let mut skewed = Liveness::new(timeout);
        let mut oracle: BTreeMap<u8, (u8, Instant)> = BTreeMap::new();
        for s in steps {
            now += Duration::from_millis(s.advance_ms);
            let node = format!("n{}", s.node);
            live.observe(&node, &format!("m{}", s.marker), now);
            skewed.observe(&node, &format!("{}-{}", skew, s.marker), now);
            match oracle.get(&s.node) {
                Some((m, _)) if *m == s.marker => {}
                _ => {
                    oracle.insert(s.node, (s.marker, now));
                }
            }
            for probe in [now, now + timeout / 2, now + timeout] {
                for n in 0u8..4 {
                    let name = format!("n{n}");
                    let expect = oracle.get(&n).is_some_and(|(_, at)| probe.saturating_duration_since(*at) < timeout);
                    prop_assert_eq!(live.is_alive(&name, probe), expect);
                    prop_assert_eq!(skewed.is_alive(&name, probe), expect);
                }
                prop_assert_eq!(live.alive(probe), skewed.alive(probe));
            }
            // The next expiry never lies: nothing alive expires before it.
            if let Some(d) = live.next_expiry(now) {
                prop_assert!(!d.is_zero() && d <= timeout);
                let alive = live.alive(now);
                prop_assert!(!alive.is_empty());
                prop_assert!(alive.iter().all(|n| live.is_alive(n, now + d - Duration::from_nanos(1))));
            } else {
                prop_assert!(live.alive(now).is_empty());
            }
        }
    }
}
