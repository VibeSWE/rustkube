use super::*;

const MIB: u64 = 1024 * 1024;

/// A process whose residency is `hot` plus whatever bursts faulted in since the
/// last release.
struct Sim {
    trim: IdleCodeTrim,
    now: Sample,
    tick: u32,
    hot: u64,
    cold: u64,
    cpu_ms: u64,
    extra: Vec<u32>,
}

impl Sim {
    fn idle(hot: u64) -> Self {
        Self {
            trim: IdleCodeTrim::default(),
            now: Sample::default(),
            tick: 0,
            hot,
            cold: 0,
            cpu_ms: 150, // 1 % of a core
            extra: Vec::new(),
        }
    }

    /// One tick in which a burst touches `burst` bytes of cold code.
    fn step(&mut self, burst: u64) {
        self.tick += 1;
        self.cold = self.cold.max(burst);
        self.now.file_bytes = self.hot + self.cold;
        self.now.cpu_ms += self.cpu_ms;
        let remaining = crate::heap_trim::ticks_until_exe_trim(u64::from(self.tick));
        let steady = remaining == 0;
        let extra = self.trim.due(self.now, remaining);
        assert!(!(steady && extra), "never two releases on one tick");
        if extra {
            self.extra.push(self.tick);
        }
        if steady || extra {
            self.cold = 0;
        }
    }
}

#[test]
fn each_idle_node_report_is_released_once_it_is_over() {
    // Every phase of the 300 s report against the release cadence, including
    // reports that always land right after a steady release.
    for phase in 0..20 {
        let mut sim = Sim::idle(26 * MIB);
        let (mut held, mut longest) = (0, 0);
        for _ in 0..400 {
            let report = sim.tick >= 20 && sim.tick % 20 == phase;
            sim.step(if report { 4 * MIB } else { 0 });
            held = if sim.cold > 0 { held + 1 } else { 0 };
            longest = longest.max(held);
        }
        assert!(
            longest <= MIN_GAP_TICKS,
            "phase {phase}: cold code stayed {longest} ticks"
        );
        assert!(sim.extra.len() <= 20, "at most one per report");
    }
}

#[test]
fn a_report_just_before_a_scheduled_release_does_not_trigger_a_second_trim() {
    let mut sim = Sim::idle(26 * MIB);
    for _ in 1..=38 {
        sim.step(0);
    }
    sim.step(4 * MIB);
    sim.step(0);
    sim.step(0);
    assert_eq!(sim.cold, 4 * MIB);
    sim.step(0); // steady release on tick 42
    assert_eq!(sim.cold, 0);
    assert!(sim.extra.is_empty());
}

#[test]
fn steady_idle_adds_no_release() {
    let mut sim = Sim::idle(26 * MIB);
    for i in 0..1000 {
        // Noise below the growth threshold.
        sim.step(if i % 7 == 0 { MIB } else { 0 });
    }
    assert!(sim.extra.is_empty(), "{:?}", sim.extra);
}

#[test]
fn sustained_load_adds_no_release() {
    let mut sim = Sim::idle(26 * MIB);
    for _ in 0..10 {
        sim.step(0);
    }
    sim.cpu_ms = QUIET_CPU_MS;
    for _ in 0..200 {
        sim.step(12 * MIB);
    }
    assert!(sim.extra.is_empty(), "{:?}", sim.extra);
    // Residency that load left behind goes once the process is quiet again.
    sim.cpu_ms = 150;
    sim.step(12 * MIB);
    assert!(sim.extra.is_empty(), "one quiet tick is not enough");
    for _ in 0..MIN_GAP_TICKS {
        sim.step(0);
    }
    assert_eq!(sim.extra.len(), 1);
}

#[test]
fn a_running_burst_is_not_interrupted() {
    let mut sim = Sim::idle(26 * MIB);
    for _ in 0..15 {
        sim.step(0);
    }
    for step in 1..=5 {
        sim.step(step * 2 * MIB);
        assert!(sim.extra.is_empty(), "still rising");
    }
    sim.step(0);
    assert_eq!(sim.extra, [21]);
}

#[test]
fn a_lasting_increase_is_accepted_after_two_releases() {
    let mut sim = Sim::idle(20 * MIB);
    for _ in 0..15 {
        sim.step(0);
    }
    sim.hot = 28 * MIB; // more code in regular use from now on
    for _ in 0..1000 {
        sim.step(0);
    }
    assert!(
        (1..=2).contains(&sim.extra.len()),
        "gives up: {:?}",
        sim.extra
    );
}

#[test]
fn slow_refaults_still_teach_the_higher_working_set() {
    let mut sim = Sim::idle(20 * MIB);
    for _ in 0..15 {
        sim.step(0);
    }
    for _ in 0..200 {
        // A lasting increase. Only half the hot pages have refaulted at
        // the first sample after each release.
        sim.hot = if sim.trim.since_release == 0 {
            14 * MIB
        } else {
            28 * MIB
        };
        sim.step(0);
    }
    assert_eq!(sim.extra.len(), 2);
}

#[test]
fn frequent_bursts_are_rate_limited() {
    let mut sim = Sim::idle(26 * MIB);
    for i in 0..1000 {
        sim.step(if i % 6 == 0 { 4 * MIB } else { 0 });
    }
    assert!(
        sim.extra
            .windows(2)
            .all(|w| matches!(w, [a, b] if b - a >= MIN_GAP_TICKS)),
        "{:?}",
        sim.extra
    );
}

#[test]
fn refaults_from_disk_pause_extra_releases() {
    let mut sim = Sim::idle(26 * MIB);
    let run = |sim: &mut Sim, ticks: u32, major_per_report: u64| {
        for _ in 0..ticks {
            let report = sim.tick.is_multiple_of(20);
            if report {
                sim.now.major_faults += major_per_report;
            }
            sim.step(if report { 4 * MIB } else { 0 });
        }
        std::mem::take(&mut sim.extra).len()
    };
    let cached = run(&mut sim, 400, 0);
    let from_disk = run(&mut sim, 400, 500);
    assert!(cached > 0);
    assert!(from_disk * 2 <= cached, "{from_disk} of {cached}");
}

#[test]
fn a_release_elsewhere_restarts_the_settling_window() {
    let mut sim = Sim::idle(26 * MIB);
    for _ in 0..15 {
        sim.step(0);
    }
    // The OpenAPI hook released; the hot set comes back over the next ticks.
    for hot in [8, 18, 26] {
        sim.hot = hot * MIB;
        sim.step(0);
    }
    for _ in 0..200 {
        sim.step(0);
    }
    assert!(sim.extra.is_empty(), "{:?}", sim.extra);
}

#[test]
fn samples_parse_procfs() {
    let statm = "90000 12500 8700 14000 0 30000 0\n";
    let stat = "42 (rust) kube (x) S 1 42 42 0 -1 4194560 9000 11 77 12 250 50 3 4 20 0 9 0 100\n";
    assert_eq!(
        Sample::parse(statm, stat, 4096, 100),
        Some(Sample {
            file_bytes: 8700 * 4096,
            cpu_ms: 3000,
            major_faults: 77,
        })
    );
    assert_eq!(Sample::parse("1 2", stat, 4096, 100), None);
    assert_eq!(Sample::parse(statm, "42 (x) S 1", 4096, 100), None);
    assert_eq!(Sample::parse(statm, stat, 4096, 0), None);
    assert!(Sample::read().is_some_and(|s| s.file_bytes > 0));
}
