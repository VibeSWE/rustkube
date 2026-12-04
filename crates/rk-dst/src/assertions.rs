//! Antithesis-style property assertions.
//!
//! | macro | passes a sweep when | fails the seed immediately when |
//! | :--- | :--- | :--- |
//! | [`dst_always!`](crate::dst_always) | it was evaluated at least once and never false | the condition is false |
//! | [`dst_sometimes!`](crate::dst_sometimes) | the condition was true in **at least one** evaluation across the sweep | never |
//! | [`dst_reachable!`](crate::dst_reachable) | the line was reached at least once across the sweep | never |
//! | [`dst_unreachable!`](crate::dst_unreachable) | the line was never reached | the line is reached |
//!
//! `sometimes`/`reachable` are what keep fault-injection tests honest: a sweep in
//! which the injected fault never fired, or the interesting interleaving never
//! happened, is **vacuous** and fails verification instead of passing silently.
//! Properties that might never even be evaluated can be pre-declared with
//! [`crate::runner::Sweep::expect_sometimes`] so their absence is caught too.
//!
//! The registry is thread-local: each `#[test]` runs on its own thread and the
//! simulation executor is single-threaded, so the macros need no context argument.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Assertion kind.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AssertKind {
    /// Must hold on every evaluation.
    Always,
    /// Must hold on at least one evaluation across the sweep.
    Sometimes,
    /// Must be reached at least once across the sweep.
    Reachable,
    /// Must never be reached.
    Unreachable,
}

impl AssertKind {
    /// Lower-case label.
    pub fn label(self) -> &'static str {
        match self {
            AssertKind::Always => "always",
            AssertKind::Sometimes => "sometimes",
            AssertKind::Reachable => "reachable",
            AssertKind::Unreachable => "unreachable",
        }
    }
}

/// Aggregated statistics of one named property.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PropertyStats {
    /// Kind.
    pub kind: AssertKind,
    /// Number of evaluations (hits for reachable/unreachable).
    pub evaluations: u64,
    /// Number of evaluations where the condition held.
    pub satisfied: u64,
    /// Number of seeds in which the property was satisfied at least once.
    pub seeds_satisfied: u64,
    /// First failure detail (always/unreachable).
    pub first_failure: Option<String>,
}

impl PropertyStats {
    fn new(kind: AssertKind) -> Self {
        PropertyStats {
            kind,
            evaluations: 0,
            satisfied: 0,
            seeds_satisfied: 0,
            first_failure: None,
        }
    }

    fn failures(&self) -> u64 {
        match self.kind {
            AssertKind::Always => self.evaluations - self.satisfied,
            AssertKind::Unreachable => self.evaluations,
            _ => 0,
        }
    }
}

/// Registry of named properties for one seed or one aggregated sweep.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AssertionRegistry {
    props: BTreeMap<&'static str, PropertyStats>,
}

impl AssertionRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    fn entry(&mut self, kind: AssertKind, name: &'static str) -> &mut PropertyStats {
        let e = self
            .props
            .entry(name)
            .or_insert_with(|| PropertyStats::new(kind));
        assert_eq!(
            e.kind,
            kind,
            "DST property {name:?} used as both {} and {}",
            e.kind.label(),
            kind.label()
        );
        e
    }

    /// Pre-declare a property so it is verified even if never evaluated.
    pub fn declare(&mut self, kind: AssertKind, name: &'static str) {
        self.entry(kind, name);
    }

    /// Record an `always` evaluation; returns `Err(detail)` on violation.
    pub fn always(
        &mut self,
        cond: bool,
        name: &'static str,
        detail: impl FnOnce() -> String,
    ) -> Result<(), String> {
        let e = self.entry(AssertKind::Always, name);
        e.evaluations += 1;
        if cond {
            e.satisfied += 1;
            Ok(())
        } else {
            let d = detail();
            let msg = if d.is_empty() {
                format!("always!({name}) violated")
            } else {
                format!("always!({name}) violated: {d}")
            };
            e.first_failure.get_or_insert_with(|| msg.clone());
            Err(msg)
        }
    }

    /// Record a `sometimes` evaluation.
    pub fn sometimes(&mut self, cond: bool, name: &'static str) {
        let e = self.entry(AssertKind::Sometimes, name);
        e.evaluations += 1;
        if cond {
            e.satisfied += 1;
        }
    }

    /// Record reaching a `reachable` point.
    pub fn reachable(&mut self, name: &'static str) {
        let e = self.entry(AssertKind::Reachable, name);
        e.evaluations += 1;
        e.satisfied += 1;
    }

    /// Record reaching an `unreachable` point; always returns `Err`.
    pub fn unreachable(
        &mut self,
        name: &'static str,
        detail: impl FnOnce() -> String,
    ) -> Result<(), String> {
        let e = self.entry(AssertKind::Unreachable, name);
        e.evaluations += 1;
        let d = detail();
        let msg = if d.is_empty() {
            format!("unreachable!({name}) reached")
        } else {
            format!("unreachable!({name}) reached: {d}")
        };
        e.first_failure.get_or_insert_with(|| msg.clone());
        Err(msg)
    }

    /// Fold one seed's registry into a sweep aggregate.
    pub fn merge_seed(&mut self, seed: &AssertionRegistry) {
        for (name, s) in &seed.props {
            let e = self.entry(s.kind, name);
            e.evaluations += s.evaluations;
            e.satisfied += s.satisfied;
            e.seeds_satisfied += u64::from(s.satisfied > 0);
            if e.first_failure.is_none() {
                e.first_failure.clone_from(&s.first_failure);
            }
        }
    }

    /// Property statistics by name.
    pub fn get(&self, name: &str) -> Option<&PropertyStats> {
        self.props.get(name)
    }

    /// Iterate all properties.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &PropertyStats)> {
        self.props.iter().map(|(k, v)| (*k, v))
    }

    /// Hard violations (always false, unreachable hit) — fail regardless of sweep size.
    pub fn safety_violations(&self) -> Vec<String> {
        self.props
            .iter()
            .filter(|(_, s)| s.failures() > 0)
            .map(|(n, s)| {
                s.first_failure
                    .clone()
                    .unwrap_or_else(|| format!("{}!({n}) failed", s.kind.label()))
            })
            .collect()
    }

    /// Liveness / anti-vacuity violations: `sometimes` never true, `reachable` never
    /// reached, `always` never evaluated.
    pub fn coverage_violations(&self) -> Vec<String> {
        self.props
            .iter()
            .filter_map(|(n, s)| match s.kind {
                AssertKind::Sometimes if s.satisfied == 0 => Some(format!(
                    "sometimes!({n}) was never satisfied ({} evaluations) — vacuous test?",
                    s.evaluations
                )),
                AssertKind::Reachable if s.satisfied == 0 => {
                    Some(format!("reachable!({n}) was never reached"))
                }
                AssertKind::Always if s.evaluations == 0 => {
                    Some(format!("always!({n}) was declared but never evaluated"))
                }
                _ => None,
            })
            .collect()
    }

    /// Render the per-property coverage table (one greppable line per property).
    pub fn render_table(&self, iters: u64) -> String {
        let mut out = String::new();
        for (name, s) in &self.props {
            let status = if s.failures() > 0 {
                "FAIL"
            } else if matches!(s.kind, AssertKind::Sometimes | AssertKind::Reachable)
                && s.satisfied == 0
            {
                "UNCOVERED"
            } else if s.kind == AssertKind::Always && s.evaluations == 0 {
                "UNEVALUATED"
            } else {
                "ok"
            };
            // `fmt::Write` on `String` is infallible.
            #[allow(clippy::let_underscore_must_use)]
            let _ = writeln!(
                out,
                "DST_PROPERTY {:<11} {:<9} evals={:<7} sat={:<7} seeds={}/{} {}",
                s.kind.label(),
                status,
                s.evaluations,
                s.satisfied,
                s.seeds_satisfied,
                iters,
                name
            );
        }
        out
    }
}

thread_local! {
    static CURRENT: RefCell<AssertionRegistry> = RefCell::new(AssertionRegistry::new());
}

/// Replace the thread's registry with an empty one, returning the old contents.
pub fn take_thread_registry() -> AssertionRegistry {
    CURRENT.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// Declare a property in the thread's registry.
pub fn declare(kind: AssertKind, name: &'static str) {
    CURRENT.with(|c| c.borrow_mut().declare(kind, name));
}

/// `always` against the thread registry; panics (failing the seed) on violation.
#[track_caller]
#[allow(clippy::panic)]
pub fn always(cond: bool, name: &'static str, detail: impl FnOnce() -> String) {
    let r = CURRENT.with(|c| c.borrow_mut().always(cond, name, detail));
    if let Err(msg) = r {
        panic!("DST {msg}");
    }
}

/// `sometimes` against the thread registry.
pub fn sometimes(cond: bool, name: &'static str) {
    CURRENT.with(|c| c.borrow_mut().sometimes(cond, name));
}

/// `reachable` against the thread registry.
pub fn reachable(name: &'static str) {
    CURRENT.with(|c| c.borrow_mut().reachable(name));
}

/// `unreachable` against the thread registry; always panics.
#[track_caller]
#[allow(clippy::panic)]
pub fn unreachable(name: &'static str, detail: impl FnOnce() -> String) {
    let r = CURRENT.with(|c| c.borrow_mut().unreachable(name, detail));
    if let Err(msg) = r {
        panic!("DST {msg}");
    }
}

/// `dst_always!(cond, "name")` / `dst_always!(cond, "name", "fmt {}", args)`.
/// Fails the current seed immediately when `cond` is false.
#[macro_export]
macro_rules! dst_always {
    ($cond:expr, $name:expr $(,)?) => {
        $crate::assertions::always($cond, $name, ::std::string::String::new)
    };
    ($cond:expr, $name:expr, $($fmt:tt)+) => {
        $crate::assertions::always($cond, $name, || ::std::format!($($fmt)+))
    };
}

/// `dst_sometimes!(cond, "name")`: must be true at least once across the sweep.
#[macro_export]
macro_rules! dst_sometimes {
    ($cond:expr, $name:expr $(,)?) => {
        $crate::assertions::sometimes($cond, $name)
    };
}

/// `dst_reachable!("name")`: must be reached at least once across the sweep.
#[macro_export]
macro_rules! dst_reachable {
    ($name:expr $(,)?) => {
        $crate::assertions::reachable($name)
    };
}

/// `dst_unreachable!("name")` / `dst_unreachable!("name", "fmt", args)`: fails the seed if reached.
#[macro_export]
macro_rules! dst_unreachable {
    ($name:expr $(,)?) => {
        $crate::assertions::unreachable($name, ::std::string::String::new)
    };
    ($name:expr, $($fmt:tt)+) => {
        $crate::assertions::unreachable($name, || ::std::format!($($fmt)+))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vacuous_sometimes_is_a_coverage_violation() {
        let mut seed = AssertionRegistry::new();
        seed.sometimes(false, "fault fired");
        seed.always(true, "invariant", String::new).unwrap();
        seed.declare(AssertKind::Reachable, "recovery path");
        let mut sweep = AssertionRegistry::new();
        sweep.merge_seed(&seed);
        assert!(sweep.safety_violations().is_empty());
        let cov = sweep.coverage_violations();
        assert_eq!(cov.len(), 2, "{cov:?}");
        assert!(sweep.render_table(1).contains("UNCOVERED"));
        seed.sometimes(true, "fault fired");
        seed.reachable("recovery path");
        let mut sweep2 = AssertionRegistry::new();
        sweep2.merge_seed(&seed);
        assert!(sweep2.coverage_violations().is_empty());
        assert_eq!(sweep2.get("fault fired").unwrap().seeds_satisfied, 1);
    }

    #[test]
    fn always_and_unreachable_violations() {
        let mut r = AssertionRegistry::new();
        assert!(r.always(false, "x", || "boom".into()).is_err());
        assert!(r.unreachable("y", String::new).is_err());
        assert_eq!(r.safety_violations().len(), 2);
    }
}
