//! Seed-sweep runner.
//!
//! ```text
//! DST_ITERS=500 cargo test -p rk-dst                           # wide sweep
//! DST_SEED=17 DST_ITERS=1 cargo test -p rk-dst <scenario> -- --nocapture   # replay
//! ```
//!
//! * `DST_SEED` — first seed (u64, default 0); `DST_ITERS` — consecutive seeds (default 32).
//! * Each seed gets a fresh [`DstCtx`] (seeded [`DstRng`], empty [`Trace`], empty
//!   thread-local assertion registry).
//! * The first failing seed (scenario `Err`, panic, or `dst_always!` violation)
//!   prints the scenario, seed, exact replay command and the last 60 operations,
//!   then fails the test.
//! * After the sweep, per-seed registries are merged; any `sometimes`/`reachable`
//!   property never satisfied fails the sweep (anti-vacuity). This coverage gate is
//!   enforced when `iters >= DST_MIN_COVERAGE_ITERS` (8) or `DST_REQUIRE_COVERAGE=1`,
//!   so single-seed replays still work.
//! * `DST_COVERAGE` / `DST_PROPERTY` lines are printed to stdout (visible with `--nocapture`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::assertions::{AssertKind, AssertionRegistry, declare, take_thread_registry};
use crate::rng::DstRng;
use crate::scheduler::ActorScheduler;
use crate::trace::Trace;

/// Sweeps smaller than this skip the `sometimes`/`reachable` gate unless forced.
pub const DST_MIN_COVERAGE_ITERS: usize = 8;

/// Sweep configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DstConfig {
    /// First seed.
    pub first_seed: u64,
    /// Number of consecutive seeds.
    pub iters: usize,
    /// Enforce the anti-vacuity coverage gate.
    pub require_coverage: bool,
}

impl DstConfig {
    /// Read `DST_SEED`, `DST_ITERS`, `DST_REQUIRE_COVERAGE`.
    #[allow(clippy::panic)]
    pub fn from_env() -> Self {
        fn var<T: std::str::FromStr>(name: &str) -> Option<T> {
            let raw = std::env::var(name).ok()?;
            match raw.trim().parse() {
                Ok(v) => Some(v),
                Err(_) => panic!("{name}={raw:?} is not a valid number"),
            }
        }
        let first_seed = var::<u64>("DST_SEED").unwrap_or(0);
        let iters = var::<usize>("DST_ITERS").unwrap_or(32).max(1);
        let require_coverage = match std::env::var("DST_REQUIRE_COVERAGE").ok().as_deref() {
            Some("1" | "true") => true,
            Some("0" | "false") => false,
            _ => iters >= DST_MIN_COVERAGE_ITERS,
        };
        DstConfig {
            first_seed,
            iters,
            require_coverage,
        }
    }
}

/// Per-seed simulation context.
#[derive(Debug)]
pub struct DstCtx {
    /// Scenario name.
    pub scenario: &'static str,
    /// This iteration's seed.
    pub seed: u64,
    /// Seeded RNG for scenario-level choices.
    pub rng: DstRng,
    /// Operation ledger and coverage counters.
    pub trace: Trace,
}

impl DstCtx {
    /// New context for `seed`.
    pub fn new(scenario: &'static str, seed: u64) -> Self {
        DstCtx {
            scenario,
            seed,
            rng: DstRng::new(seed),
            trace: Trace::new(),
        }
    }

    /// A scheduler with an independent seeded stream, recording into this trace.
    pub fn scheduler<'a>(&mut self) -> ActorScheduler<'a> {
        ActorScheduler::new(self.rng.fork(0x5c4e_d01e)).with_trace(self.trace.clone())
    }

    /// Independent RNG stream for a simulated component.
    pub fn fork_rng(&mut self, salt: u64) -> DstRng {
        self.rng.fork(salt)
    }
}

/// Result of a successful sweep.
#[derive(Clone, Debug)]
pub struct SweepReport {
    /// Scenario name.
    pub scenario: &'static str,
    /// Configuration used.
    pub config: DstConfig,
    /// Merged assertion registry.
    pub registry: AssertionRegistry,
    /// Summed trace counters.
    pub counters: BTreeMap<String, u64>,
}

impl SweepReport {
    /// Render the `DST_COVERAGE` summary + property table.
    // `fmt::Write` on `String` is infallible.
    #[allow(clippy::let_underscore_must_use)]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "DST_COVERAGE scenario={} first_seed={} iters={}",
            self.scenario, self.config.first_seed, self.config.iters
        );
        for (k, v) in &self.counters {
            let _ = write!(out, " {k}={v}");
        }
        out.push('\n');
        out.push_str(&self.registry.render_table(self.config.iters as u64));
        out
    }
}

/// Builder for a seed sweep with pre-declared properties.
#[derive(Debug)]
pub struct Sweep {
    scenario: &'static str,
    config: DstConfig,
    declared: Vec<(AssertKind, &'static str)>,
}

impl Sweep {
    /// Sweep configured from the environment.
    pub fn new(scenario: &'static str) -> Self {
        Sweep {
            scenario,
            config: DstConfig::from_env(),
            declared: Vec::new(),
        }
    }

    /// Override the configuration (tests of the runner itself).
    pub fn config(mut self, config: DstConfig) -> Self {
        self.config = config;
        self
    }

    /// Pre-declare `sometimes` properties so a property that is never even
    /// evaluated is still reported as uncovered.
    pub fn expect_sometimes(mut self, names: &[&'static str]) -> Self {
        self.declared
            .extend(names.iter().map(|n| (AssertKind::Sometimes, *n)));
        self
    }

    /// Pre-declare `reachable` points.
    pub fn expect_reachable(mut self, names: &[&'static str]) -> Self {
        self.declared
            .extend(names.iter().map(|n| (AssertKind::Reachable, *n)));
        self
    }

    /// Pre-declare `always` properties that must be evaluated at least once.
    pub fn expect_always(mut self, names: &[&'static str]) -> Self {
        self.declared
            .extend(names.iter().map(|n| (AssertKind::Always, *n)));
        self
    }

    fn replay_cmd(&self, seed: u64) -> String {
        format!(
            "DST_SEED={seed} DST_ITERS=1 cargo test -p rk-dst {} -- --nocapture",
            self.scenario
        )
    }

    /// Run the sweep; panics with a full failure dump on the first failing seed or
    /// on a coverage-gate violation.
    #[allow(clippy::panic, clippy::print_stdout, clippy::print_stderr)]
    pub fn run<F>(self, mut scenario: F) -> SweepReport
    where
        F: FnMut(&mut DstCtx) -> Result<(), String>,
    {
        let cfg = self.config.clone();
        let mut sweep_reg = AssertionRegistry::new();
        let mut counters: BTreeMap<String, u64> = BTreeMap::new();
        for i in 0..cfg.iters as u64 {
            let seed = cfg.first_seed.wrapping_add(i);
            drop(take_thread_registry());
            for (kind, name) in &self.declared {
                declare(*kind, name);
            }
            let mut ctx = DstCtx::new(self.scenario, seed);
            let outcome = catch_unwind(AssertUnwindSafe(|| scenario(&mut ctx)));
            let seed_reg = take_thread_registry();
            let error = match outcome {
                Ok(Ok(())) => seed_reg.safety_violations().into_iter().next(),
                Ok(Err(e)) => Some(e),
                Err(panic) => Some(
                    panic
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                        .unwrap_or_else(|| "non-string panic payload".into()),
                ),
            };
            if let Some(error) = error {
                let mut dump = String::new();
                // `fmt::Write` on `String` is infallible.
                #[allow(clippy::let_underscore_must_use)]
                {
                    let _ = writeln!(
                        dump,
                        "\n==================== DST FAILURE ===================="
                    );
                    let _ = writeln!(dump, "scenario : {}", self.scenario);
                    let _ = writeln!(
                        dump,
                        "seed     : {seed} (sweep first_seed={} iters={}, failing iteration {i})",
                        cfg.first_seed, cfg.iters
                    );
                    let _ = writeln!(dump, "error    : {error}");
                    let _ = writeln!(dump, "replay   : {}", self.replay_cmd(seed));
                    let _ = writeln!(dump, "counters : {:?}", ctx.trace.counts());
                }
                dump.push_str(&ctx.trace.render_tail());
                dump.push_str("=====================================================");
                eprintln!("{dump}");
                panic!(
                    "DST scenario {} failed at seed {seed}: {error}\nreplay: {}",
                    self.scenario,
                    self.replay_cmd(seed)
                );
            }
            sweep_reg.merge_seed(&seed_reg);
            for (k, v) in ctx.trace.counts() {
                *counters.entry(k).or_default() += v;
            }
        }
        let report = SweepReport {
            scenario: self.scenario,
            config: cfg.clone(),
            registry: sweep_reg,
            counters,
        };
        println!("{}", report.render());
        let coverage = report.registry.coverage_violations();
        if !coverage.is_empty() {
            if cfg.require_coverage {
                panic!(
                    "DST scenario {} passed every seed but its coverage gate failed (seeds {}..{}):\n  {}\n{}",
                    self.scenario,
                    cfg.first_seed,
                    cfg.first_seed.wrapping_add(cfg.iters as u64),
                    coverage.join("\n  "),
                    report.render()
                );
            }
            println!(
                "DST_COVERAGE_SKIPPED scenario={} iters={} (< {DST_MIN_COVERAGE_ITERS}; set DST_REQUIRE_COVERAGE=1 to enforce): {}",
                self.scenario,
                cfg.iters,
                coverage.join("; ")
            );
        }
        report
    }
}

/// Run `scenario` over the `DST_SEED`/`DST_ITERS` sweep. See the module docs.
pub fn run_seeded<F>(scenario_name: &'static str, scenario: F) -> SweepReport
where
    F: FnMut(&mut DstCtx) -> Result<(), String>,
{
    Sweep::new(scenario_name).run(scenario)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(iters: usize, require: bool) -> DstConfig {
        DstConfig {
            first_seed: 100,
            iters,
            require_coverage: require,
        }
    }

    #[test]
    fn sweep_aggregates_and_passes() {
        let report = Sweep::new("unit_ok").config(cfg(16, true)).run(|ctx| {
            ctx.trace.count("ops");
            crate::dst_always!(ctx.seed >= 100, "seed in range");
            crate::dst_sometimes!(ctx.rng.chance(1, 2), "coin heads");
            Ok(())
        });
        assert_eq!(report.counters["ops"], 16);
        assert_eq!(
            report.registry.get("seed in range").unwrap().evaluations,
            16
        );
        assert!(
            report
                .render()
                .starts_with("DST_COVERAGE scenario=unit_ok first_seed=100 iters=16 ops=16")
        );
    }

    #[test]
    fn vacuous_sweep_fails_the_gate() {
        let r = catch_unwind(|| {
            Sweep::new("unit_vacuous")
                .config(cfg(8, true))
                .expect_sometimes(&["never declared+never hit"])
                .run(|_| Ok(()))
        });
        let msg = r.unwrap_err().downcast::<String>().unwrap();
        assert!(msg.contains("coverage gate failed"), "{msg}");
    }

    #[test]
    fn failing_seed_reports_replay() {
        let r = catch_unwind(|| {
            Sweep::new("unit_fail").config(cfg(8, false)).run(|ctx| {
                if ctx.seed == 103 {
                    Err("boom".into())
                } else {
                    Ok(())
                }
            })
        });
        let msg = r.unwrap_err().downcast::<String>().unwrap();
        assert!(
            msg.contains("seed 103") && msg.contains("DST_SEED=103 DST_ITERS=1"),
            "{msg}"
        );
    }
}
