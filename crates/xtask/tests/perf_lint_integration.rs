//! Comprehensive unit & integration tests for `cargo xtask perf-lint`.
//!
//! Covers every single static rule ID (all 17 rules across Items 1–6) with
//! positive triggers, negative/clean cases, `// PERF-ALLOW(<id>): <reason>` and
//! `// BCE: <reason>` suppressions (including empty-reason rejection), `#[cfg(test)]`
//! & test-file skipping, `--strict` exit-code behavior, hot-crate auto-discovery
//! from `Cargo.toml`, and optional `--asm` / `--llvm-lines` / `--type-sizes` parsers.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use xtask::perf_lint::{self, CrateMeta, Finding, PerfLintOptions, PerfRuleId, Severity};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let root = std::env::temp_dir().join(format!("rustkube-perf-lint-{label}-{pid}-{seq}"));
        drop(fs::remove_dir_all(&root));
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn write(&self, rel: &str, contents: &str) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, contents).expect("write fixture file");
        path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.root));
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn hot_crate() -> CrateMeta {
    CrateMeta {
        name: "rk-hot".to_owned(),
        dir: PathBuf::from("crates/rk-hot"),
        is_hot: true,
        is_shipped: true,
    }
}

fn cold_shipped_crate() -> CrateMeta {
    CrateMeta {
        name: "rk-cold".to_owned(),
        dir: PathBuf::from("crates/rk-cold"),
        is_hot: false,
        is_shipped: true,
    }
}

fn non_shipped_crate() -> CrateMeta {
    CrateMeta {
        name: "xtask".to_owned(),
        dir: PathBuf::from("crates/xtask"),
        is_hot: false,
        is_shipped: false,
    }
}

fn lint(src: &str, krate: &CrateMeta) -> Vec<Finding> {
    perf_lint::lint_source_snippet(src, krate, Path::new("src/lib.rs"))
}

fn has_rule(findings: &[Finding], rule: PerfRuleId) -> bool {
    findings.iter().any(|f| f.rule == rule)
}

// ============================================================================
// Rule 1a: unjustified-indexing-allow (ERROR)
// ============================================================================

#[test]
fn rule_unjustified_indexing_allow() {
    assert_eq!(
        PerfRuleId::UnjustifiedIndexingAllow.severity(),
        Severity::Error
    );

    // Positive: bare allow without BCE comment
    let bad = r#"
        #[allow(clippy::indexing_slicing)]
        fn f(xs: &[u8]) -> u8 { xs[0] }
    "#;
    assert!(has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::UnjustifiedIndexingAllow
    ));

    // Positive: multi-lint allow + empty BCE reason must STILL trigger!
    let empty_bce = r#"
        // BCE:
        #[allow(dead_code, clippy::indexing_slicing)]
        fn f(xs: &[u8]) -> u8 { xs[0] }
    "#;
    assert!(has_rule(
        &lint(empty_bce, &hot_crate()),
        PerfRuleId::UnjustifiedIndexingAllow
    ));

    // Negative: justified with `// BCE: <reason>`
    let good_bce = r#"
        // BCE: caller guarantees xs.len() >= 1 via slice split_first
        #[allow(clippy::indexing_slicing)]
        fn f(xs: &[u8]) -> u8 { xs[0] }
    "#;
    assert!(!has_rule(
        &lint(good_bce, &hot_crate()),
        PerfRuleId::UnjustifiedIndexingAllow
    ));

    // Negative: justified with `// PERF-ALLOW(unjustified-indexing-allow): <reason>`
    let good_allow = r#"
        // PERF-ALLOW(unjustified-indexing-allow): fixed-size const table
        #[allow(clippy::indexing_slicing)]
        fn f(xs: &[u8; 4]) -> u8 { xs[0] }
    "#;
    assert!(!has_rule(
        &lint(good_allow, &hot_crate()),
        PerfRuleId::UnjustifiedIndexingAllow
    ));

    // Negative: skipped inside `#[cfg(test)]`
    let in_test = r#"
        #[cfg(test)]
        mod tests {
            #[allow(clippy::indexing_slicing)]
            fn helper(xs: &[u8]) -> u8 { xs[0] }
        }
    "#;
    assert!(!has_rule(
        &lint(in_test, &hot_crate()),
        PerfRuleId::UnjustifiedIndexingAllow
    ));
}

// ============================================================================
// Rule 1b: unhoisted-multi-index-loop (ERROR)
// ============================================================================

#[test]
fn rule_unhoisted_multi_index_loop() {
    assert_eq!(
        PerfRuleId::UnhoistedMultiIndexLoop.severity(),
        Severity::Error
    );

    // Positive: 2 distinct slices indexed by `i` in `for i in 0..` without `.min(`
    let bad = r#"
        fn dot(a: &[u64], b: &[u64]) -> u64 {
            let mut sum = 0;
            for i in 0..a.len() {
                sum += a[i] * b[i];
            }
            sum
        }
    "#;
    assert!(has_rule(
        &lint(bad, &hot_crate()),
        PerfRuleId::UnhoistedMultiIndexLoop
    ));

    // Negative: cold crate (rule is hot-crate only)
    assert!(!has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::UnhoistedMultiIndexLoop
    ));

    // Negative: hoisted `.min(` clamp before the loop
    let hoisted = r#"
        fn dot(a: &[u64], b: &[u64]) -> u64 {
            let n = a.len().min(b.len());
            let a = &a[..n];
            let b = &b[..n];
            let mut sum = 0;
            for i in 0..n {
                sum += a[i] * b[i];
            }
            sum
        }
    "#;
    assert!(!has_rule(
        &lint(hoisted, &hot_crate()),
        PerfRuleId::UnhoistedMultiIndexLoop
    ));

    // Negative: single slice indexed twice
    let single = r#"
        fn adj(a: &[u64]) -> u64 {
            let mut sum = 0;
            for i in 0..a.len().saturating_sub(1) {
                sum += a[i] + a[i + 1];
            }
            sum
        }
    "#;
    assert!(!has_rule(
        &lint(single, &hot_crate()),
        PerfRuleId::UnhoistedMultiIndexLoop
    ));

    // Suppressed via PERF-ALLOW
    let suppressed = r#"
        fn dot(a: &[u64], b: &[u64]) -> u64 {
            let mut sum = 0;
            // PERF-ALLOW(unhoisted-multi-index-loop): fixed equal-length arrays
            for i in 0..a.len() {
                sum += a[i] * b[i];
            }
            sum
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::UnhoistedMultiIndexLoop
    ));
}

// ============================================================================
// Rule 2: inline-cold-error-format (WARN)
// ============================================================================

#[test]
fn rule_inline_cold_error_format() {
    assert_eq!(PerfRuleId::InlineColdErrorFormat.severity(), Severity::Warn);

    let bad_fmt = r#"
        fn parse(x: u32) -> Result<u32, String> {
            if x == 0 {
                return Err(format!("bad {x}"));
            }
            Ok(x)
        }
    "#;
    assert!(has_rule(
        &lint(bad_fmt, &hot_crate()),
        PerfRuleId::InlineColdErrorFormat
    ));

    let bad_ok_or = r#"
        fn get(v: Option<u32>) -> Result<u32, String> {
            v.ok_or_else(|| format!("missing"))
        }
    "#;
    assert!(has_rule(
        &lint(bad_ok_or, &hot_crate()),
        PerfRuleId::InlineColdErrorFormat
    ));

    let bad_struct = r#"
        fn check(x: u32) -> Result<u32, MyErr> {
            if x == 0 {
                return Err(MyErr { code: 400, detail: "zero" });
            }
            Ok(x)
        }
    "#;
    assert!(has_rule(
        &lint(bad_struct, &hot_crate()),
        PerfRuleId::InlineColdErrorFormat
    ));

    // Negative: `#[cold]` function is allowed
    let cold_fn = r#"
        #[cold]
        #[inline(never)]
        fn err_bad(x: u32) -> Result<u32, String> {
            Err(format!("bad {x}"))
        }
    "#;
    assert!(!has_rule(
        &lint(cold_fn, &hot_crate()),
        PerfRuleId::InlineColdErrorFormat
    ));

    // Negative: cold crate
    assert!(!has_rule(
        &lint(bad_fmt, &cold_shipped_crate()),
        PerfRuleId::InlineColdErrorFormat
    ));

    // Suppressed
    let suppressed = r#"
        fn parse(x: u32) -> Result<u32, String> {
            // PERF-ALLOW(inline-cold-error-format): startup-only config parse
            Err(format!("bad {x}"))
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::InlineColdErrorFormat
    ));
}

// ============================================================================
// Rule 3a: dyn-in-hot-loop (WARN)
// ============================================================================

#[test]
fn rule_dyn_in_hot_loop() {
    assert_eq!(PerfRuleId::DynInHotLoop.severity(), Severity::Warn);

    let bad_ref = r#"
        fn run(items: &[u32], sink: &dyn Fn(u32)) {
            for &x in items {
                let d: &dyn Fn(u32) = sink;
                d(x);
            }
        }
    "#;
    assert!(has_rule(
        &lint(bad_ref, &hot_crate()),
        PerfRuleId::DynInHotLoop
    ));

    let bad_box = r#"
        fn run(n: usize) {
            let mut i = 0;
            while i < n {
                let _b: Box<dyn core::fmt::Debug> = Box::new(i);
                i += 1;
            }
        }
    "#;
    assert!(has_rule(
        &lint(bad_box, &hot_crate()),
        PerfRuleId::DynInHotLoop
    ));

    // Negative: outside loop
    let outside = r#"
        fn setup(f: &mut dyn FnMut()) {
            f();
        }
    "#;
    assert!(!has_rule(
        &lint(outside, &hot_crate()),
        PerfRuleId::DynInHotLoop
    ));

    // Suppressed
    let suppressed = r#"
        fn run(items: &[u32], sink: &dyn Fn(u32)) {
            for &x in items {
                // PERF-ALLOW(dyn-in-hot-loop): cold fallback hook
                let d: &dyn Fn(u32) = sink;
                d(x);
            }
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::DynInHotLoop
    ));
}

// ============================================================================
// Rule 3b: large-generic-fn (WARN)
// ============================================================================

#[test]
fn rule_large_generic_fn() {
    assert_eq!(PerfRuleId::LargeGenericFn.severity(), Severity::Warn);

    let mut body = String::from("fn big<T: Clone>(x: T) -> usize {\n    let mut n = 0;\n");
    for _ in 0..42 {
        body.push_str("    n += 1;\n");
    }
    body.push_str("    let _ = x.clone();\n    n\n}\n");

    assert!(has_rule(
        &lint(&body, &cold_shipped_crate()),
        PerfRuleId::LargeGenericFn
    ));
    // Non-shipped crate (`xtask`) should NOT trigger
    assert!(!has_rule(
        &lint(&body, &non_shipped_crate()),
        PerfRuleId::LargeGenericFn
    ));

    // `impl Trait` parameter > 40 lines triggers too
    let mut impl_body = String::from("fn big_impl(x: impl Copy) -> usize {\n    let mut n = 0;\n");
    for _ in 0..42 {
        impl_body.push_str("    n += 1;\n");
    }
    impl_body.push_str("    let _ = x;\n    n\n}\n");
    assert!(has_rule(
        &lint(&impl_body, &hot_crate()),
        PerfRuleId::LargeGenericFn
    ));

    // Short generic fn (<= 40 lines) is clean
    let short = "fn tiny<T: Copy>(x: T) -> T { x }\n";
    assert!(!has_rule(
        &lint(short, &hot_crate()),
        PerfRuleId::LargeGenericFn
    ));

    // Lifetime-only fn > 40 lines is NOT monomorphized per type
    let mut lt_body =
        String::from("fn lt_only<'a>(x: &'a str) -> usize {\n    let mut n = x.len();\n");
    for _ in 0..42 {
        lt_body.push_str("    n += 1;\n");
    }
    lt_body.push_str("    n\n}\n");
    assert!(!has_rule(
        &lint(&lt_body, &hot_crate()),
        PerfRuleId::LargeGenericFn
    ));

    // Suppressed
    let suppressed = format!("// PERF-ALLOW(large-generic-fn): single concrete caller\n{body}");
    assert!(!has_rule(
        &lint(&suppressed, &hot_crate()),
        PerfRuleId::LargeGenericFn
    ));
}

// ============================================================================
// Rule 4a: siphash-internal-key (ERROR)
// ============================================================================

#[test]
fn rule_siphash_internal_key() {
    assert_eq!(PerfRuleId::SiphashInternalKey.severity(), Severity::Error);

    // Positive: imported std::collections::HashMap<SymId, u32> and HashSet<Revision>
    let bad = r#"
        use std::collections::{HashMap, HashSet};
        struct S {
            a: HashMap<SymId, u32>,
            b: HashSet<Revision>,
            c: std::collections::HashMap<u64, Vec<u8>>,
        }
    "#;
    let findings = lint(bad, &cold_shipped_crate());
    let hits = findings
        .iter()
        .filter(|f| f.rule == PerfRuleId::SiphashInternalKey)
        .count();
    assert_eq!(
        hits, 3,
        "expected all 3 internal-key SipHash collections to trigger"
    );

    // Negative: untrusted String / &str / Vec<u8> keys remain allowed
    let untrusted = r#"
        use std::collections::{HashMap, HashSet};
        struct S<'a> {
            a: HashMap<String, u32>,
            b: HashMap<&'a str, u32>,
            c: HashSet<Vec<u8>>,
        }
    "#;
    assert!(!has_rule(
        &lint(untrusted, &hot_crate()),
        PerfRuleId::SiphashInternalKey
    ));

    // Negative: explicit custom BuildHasher (3-arg HashMap / 2-arg HashSet)
    let custom_hasher = r#"
        use std::collections::{HashMap, HashSet};
        use std::hash::BuildHasherDefault;
        struct S {
            a: HashMap<u64, u32, BuildHasherDefault<MyHasher>>,
            b: HashSet<SlotId, BuildHasherDefault<MyHasher>>,
        }
    "#;
    assert!(!has_rule(
        &lint(custom_hasher, &hot_crate()),
        PerfRuleId::SiphashInternalKey
    ));

    // Suppressed with non-empty reason (empty reason rejected)
    let empty_sup = r#"
        use std::collections::HashMap;
        struct S {
            // PERF-ALLOW(siphash-internal-key):
            a: HashMap<u32, u32>,
        }
    "#;
    assert!(has_rule(
        &lint(empty_sup, &hot_crate()),
        PerfRuleId::SiphashInternalKey
    ));

    let valid_sup = r#"
        use std::collections::HashMap;
        struct S {
            // PERF-ALLOW(siphash-internal-key): untrusted peer-chosen stream id
            a: HashMap<u32, u32>,
        }
    "#;
    assert!(!has_rule(
        &lint(valid_sup, &hot_crate()),
        PerfRuleId::SiphashInternalKey
    ));
}

// ============================================================================
// Rule 4b: hot-loop-alloc (ERROR)
// ============================================================================

#[test]
fn rule_hot_loop_alloc() {
    assert_eq!(PerfRuleId::HotLoopAlloc.severity(), Severity::Error);

    let bad = r#"
        fn scan(xs: &[&str]) {
            for s in xs {
                let _a = s.to_string();
                let _b = s.to_owned();
                let _c = s.as_bytes().to_vec();
                let _d = format!("{s}");
                let _e: Vec<u8> = Vec::new();
                let _f = String::new();
            }
        }
    "#;
    let hits = lint(bad, &hot_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::HotLoopAlloc)
        .count();
    assert_eq!(hits, 6, "all 6 hot-loop-alloc patterns must trigger");

    // Negative: cold crate
    assert!(!has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::HotLoopAlloc
    ));

    // Negative: outside loop
    let outside = r#"
        fn setup(s: &str) -> String {
            let _v: Vec<u8> = Vec::new();
            s.to_owned()
        }
    "#;
    assert!(!has_rule(
        &lint(outside, &hot_crate()),
        PerfRuleId::HotLoopAlloc
    ));

    // Suppressed
    let suppressed = r#"
        fn scan(xs: &[&str]) {
            // PERF-ALLOW(hot-loop-alloc): cold startup path
            for s in xs {
                let _a = s.to_string();
            }
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::HotLoopAlloc
    ));
}

// ============================================================================
// Rule 4c: unbounded-tls-scratch (ERROR)
// ============================================================================

#[test]
fn rule_unbounded_tls_scratch() {
    assert_eq!(PerfRuleId::UnboundedTlsScratch.severity(), Severity::Error);

    let bad = r#"
        use std::cell::RefCell;
        thread_local! {
            static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
    "#;
    assert!(has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::UnboundedTlsScratch
    ));

    // Negative: guarded with shrink_to / 64 * 1024
    let bounded = r#"
        use std::cell::RefCell;
        const MAX_SCRATCH: usize = 64 * 1024;
        thread_local! {
            static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        fn reset(v: &mut Vec<u8>) {
            if v.capacity() > MAX_SCRATCH {
                v.shrink_to(MAX_SCRATCH);
            }
        }
    "#;
    assert!(!has_rule(
        &lint(bounded, &cold_shipped_crate()),
        PerfRuleId::UnboundedTlsScratch
    ));

    // Suppressed
    let suppressed = r#"
        use std::cell::RefCell;
        // PERF-ALLOW(unbounded-tls-scratch): bounded by MAX_FRAME = 16 KiB
        thread_local! {
            static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::UnboundedTlsScratch
    ));
}

// ============================================================================
// Rule 4d: self-field-aliasing-loop (WARN, non-blocking!)
// ============================================================================

#[test]
fn rule_self_field_aliasing_loop() {
    assert_eq!(PerfRuleId::SelfFieldAliasingLoop.severity(), Severity::Warn);

    let bad = r#"
        impl Foo {
            fn update(&mut self, n: usize) {
                for i in 0..n {
                    self.dst.push(self.src[i]);
                }
            }
        }
    "#;
    let findings = lint(bad, &hot_crate());
    let f = findings
        .iter()
        .find(|f| f.rule == PerfRuleId::SelfFieldAliasingLoop)
        .expect("self-field-aliasing-loop must trigger");
    assert_eq!(f.severity, Severity::Warn);

    // Negative: destructured `let Self { dst, src, .. } = self;`
    let good = r#"
        impl Foo {
            fn update(&mut self) {
                let Self { dst, src, .. } = self;
                for &x in src.iter() {
                    dst.push(x);
                }
            }
        }
    "#;
    assert!(!has_rule(
        &lint(good, &hot_crate()),
        PerfRuleId::SelfFieldAliasingLoop
    ));

    // Suppressed
    let suppressed = r#"
        impl Foo {
            fn update(&mut self, n: usize) {
                // PERF-ALLOW(self-field-aliasing-loop): cold rebuild path
                for i in 0..n {
                    self.dst.push(self.src[i]);
                }
            }
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::SelfFieldAliasingLoop
    ));
}

// ============================================================================
// Rule 5a: repr-c-field-order (WARN)
// ============================================================================

#[test]
fn rule_repr_c_field_order() {
    assert_eq!(PerfRuleId::ReprCFieldOrder.severity(), Severity::Warn);

    let bad = r#"
        #[repr(C)]
        struct Padded {
            a: u8,
            b: u64,
            c: u8,
        }
    "#;
    assert!(has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::ReprCFieldOrder
    ));

    // Negative: descending alignment
    let good = r#"
        #[repr(C)]
        struct Tight {
            b: u64,
            a: u8,
            c: u8,
        }
    "#;
    assert!(!has_rule(
        &lint(good, &cold_shipped_crate()),
        PerfRuleId::ReprCFieldOrder
    ));

    // Negative: naturally packed with 0 internal padding (like HotMetaRow)
    let zero_pad = r#"
        #[repr(C, align(64))]
        struct Row {
            gvk: u16,
            flags: u16,
            ns: SymId,
            name: SymId,
            node: u32,
            rev: u64,
        }
    "#;
    assert!(!has_rule(
        &lint(zero_pad, &cold_shipped_crate()),
        PerfRuleId::ReprCFieldOrder
    ));

    // Suppressed
    let suppressed = r#"
        // PERF-ALLOW(repr-c-field-order): Linux kernel ABI struct layout
        #[repr(C)]
        struct KernelHdr {
            kind: u8,
            addr: u64,
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::ReprCFieldOrder
    ));
}

// ============================================================================
// Rule 5b: missed-int-niche (WARN)
// ============================================================================

#[test]
fn rule_missed_int_niche() {
    assert_eq!(PerfRuleId::MissedIntNiche.severity(), Severity::Warn);

    let bad = r#"
        struct Entry {
            a: Option<u32>,
            b: Option<u64>,
            c: Option<usize>,
            d: Option<i32>,
            e: Option<i64>,
        }
    "#;
    let hits = lint(bad, &hot_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::MissedIntNiche)
        .count();
    assert_eq!(hits, 5);

    // Negative: NonZero* and cold crate
    let good = r#"
        struct Entry {
            a: Option<core::num::NonZeroU32>,
            b: Option<String>,
        }
    "#;
    assert!(!has_rule(
        &lint(good, &hot_crate()),
        PerfRuleId::MissedIntNiche
    ));
    assert!(!has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::MissedIntNiche
    ));

    // Suppressed
    let suppressed = r#"
        struct Entry {
            // PERF-ALLOW(missed-int-niche): zero is a valid port/offset
            a: Option<u32>,
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::MissedIntNiche
    ));
}

// ============================================================================
// Rule 5c: unpacked-bool-fields (WARN)
// ============================================================================

#[test]
fn rule_unpacked_bool_fields() {
    assert_eq!(PerfRuleId::UnpackedBoolFields.severity(), Severity::Warn);

    let bad = r#"
        struct Flags {
            a: bool,
            b: bool,
            c: bool,
        }
    "#;
    assert!(has_rule(
        &lint(bad, &hot_crate()),
        PerfRuleId::UnpackedBoolFields
    ));

    // Negative: only 2 bools, or cold crate
    let two_bools = "struct Two { a: bool, b: bool }";
    assert!(!has_rule(
        &lint(two_bools, &hot_crate()),
        PerfRuleId::UnpackedBoolFields
    ));
    assert!(!has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::UnpackedBoolFields
    ));

    // Suppressed
    let suppressed = r#"
        // PERF-ALLOW(unpacked-bool-fields): config builder constructed once
        struct Flags { a: bool, b: bool, c: bool }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::UnpackedBoolFields
    ));
}

// ============================================================================
// Rule 5d: missing-size-assert (WARN)
// ============================================================================

#[test]
fn rule_missing_size_assert() {
    assert_eq!(PerfRuleId::MissingSizeAssert.severity(), Severity::Warn);

    let bad = "pub struct HotItem { pub id: u64 }\n";
    assert!(has_rule(
        &lint(bad, &hot_crate()),
        PerfRuleId::MissingSizeAssert
    ));

    // Negative: has `const _: () = assert!(size_of::<HotItem>() == 8);`
    let good = r#"
        pub struct HotItem { pub id: u64 }
        const _: () = assert!(core::mem::size_of::<HotItem>() == 8);
    "#;
    assert!(!has_rule(
        &lint(good, &hot_crate()),
        PerfRuleId::MissingSizeAssert
    ));

    // Positive: `pub(crate)`, `pub(super)`, and private hot state (e.g. rk-wire's
    // `Reader` / `PathStack` / `Seen`) need the same guard as `pub` structs.
    for src in [
        "pub(crate) struct Reader<'a> { buf: &'a [u8], pos: usize }\n",
        "pub(super) struct Hand(u64, u64);\n",
        "struct PathStack { depth: u32 }\n",
    ] {
        let findings = lint(src, &hot_crate());
        assert!(
            has_rule(&findings, PerfRuleId::MissingSizeAssert),
            "{src}: {findings:?}"
        );
    }
    let crate_msg = lint("pub(crate) struct Seen { a: u64 }\n", &hot_crate());
    assert!(
        crate_msg
            .iter()
            .any(|f| f.message.contains("`pub(crate) struct Seen`")),
        "{crate_msg:?}"
    );
    assert!(!has_rule(
        &lint(
            "pub(crate) struct Seen { a: u64 }\nconst _: () = assert!(size_of::<Seen>() <= 8);\n",
            &hot_crate()
        ),
        PerfRuleId::MissingSizeAssert
    ));

    // Negative: unit struct or cold crate
    assert!(!has_rule(
        &lint("pub struct Marker;\n", &hot_crate()),
        PerfRuleId::MissingSizeAssert
    ));
    assert!(!has_rule(
        &lint("struct Private;\n", &hot_crate()),
        PerfRuleId::MissingSizeAssert
    ));
    assert!(!has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::MissingSizeAssert
    ));

    // Suppressed
    let suppressed = r#"
        // PERF-ALLOW(missing-size-assert): builder type not stored in arrays
        pub struct HotItem { pub id: u64 }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::MissingSizeAssert
    ));
}

// ============================================================================
// Rule 6a: tokio-sync-lock (WARN)
// ============================================================================

#[test]
fn rule_tokio_sync_lock() {
    assert_eq!(PerfRuleId::TokioSyncLock.severity(), Severity::Warn);

    let bad_use = "use tokio::sync::{Mutex, RwLock};\n";
    let hits = lint(bad_use, &cold_shipped_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::TokioSyncLock)
        .count();
    assert_eq!(hits, 2);

    let bad_path = "struct S { m: tokio::sync::Mutex<u32> }\n";
    assert!(has_rule(
        &lint(bad_path, &cold_shipped_crate()),
        PerfRuleId::TokioSyncLock
    ));

    // Negative: std::sync::Mutex
    let good = "use std::sync::{Mutex, RwLock};\n";
    assert!(!has_rule(
        &lint(good, &cold_shipped_crate()),
        PerfRuleId::TokioSyncLock
    ));

    // Suppressed
    let suppressed = r#"
        // PERF-ALLOW(tokio-sync-lock): held across await
        use tokio::sync::Mutex;
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::TokioSyncLock
    ));
}

// ============================================================================
// Rule 6b: arc-clone-in-loop (WARN)
// ============================================================================

#[test]
fn rule_arc_clone_in_loop() {
    assert_eq!(PerfRuleId::ArcCloneInLoop.severity(), Severity::Warn);

    let bad = r#"
        fn fanout(items: &[Arc<u32>], out: &mut Vec<Arc<u32>>) {
            for x in items {
                out.push(Arc::clone(x));
            }
        }
    "#;
    assert!(has_rule(
        &lint(bad, &hot_crate()),
        PerfRuleId::ArcCloneInLoop
    ));
    assert!(!has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::ArcCloneInLoop
    ));

    // Negative: outside loop
    let outside = "fn dup(x: &Arc<u32>) -> Arc<u32> { Arc::clone(x) }\n";
    assert!(!has_rule(
        &lint(outside, &hot_crate()),
        PerfRuleId::ArcCloneInLoop
    ));

    // Suppressed
    let suppressed = r#"
        fn fanout(items: &[Arc<u32>], out: &mut Vec<Arc<u32>>) {
            for x in items {
                // PERF-ALLOW(arc-clone-in-loop): shared immutable snapshot handle per subscriber
                out.push(Arc::clone(x));
            }
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::ArcCloneInLoop
    ));
}

// ============================================================================
// Rule 6c: alloc-under-lock (WARN)
// ============================================================================

#[test]
fn rule_alloc_under_lock() {
    assert_eq!(PerfRuleId::AllocUnderLock.severity(), Severity::Warn);

    let bad = r#"
        fn f(mu: &std::sync::Mutex<Vec<String>>, id: u32) {
            let mut g = mu.lock().unwrap();
            let s = format!("item-{id}");
            let t = id.to_string();
            let _v: Vec<u8> = Vec::with_capacity(64);
            g.push(s);
            g.push(t);
        }
    "#;
    let hits = lint(bad, &cold_shipped_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::AllocUnderLock)
        .count();
    assert_eq!(hits, 3);

    // Negative: dropped before allocating, or inner scope ended, or io::Read::read(&mut buf)
    let good = r#"
        fn f(mu: &std::sync::Mutex<u32>, r: &mut impl std::io::Read) {
            let val = {
                let g = mu.lock().unwrap();
                *g
            };
            let _s = format!("{val}");

            let g2 = mu.lock().unwrap();
            let v2 = *g2;
            drop(g2);
            let _t = v2.to_string();

            let mut buf = [0u8; 8];
            let _n = r.read(&mut buf);
            let _u = format!("ok");
        }
    "#;
    assert!(!has_rule(
        &lint(good, &cold_shipped_crate()),
        PerfRuleId::AllocUnderLock
    ));

    // Suppressed
    let suppressed = r#"
        fn f(mu: &std::sync::Mutex<Vec<String>>, id: u32) {
            let mut g = mu.lock().unwrap();
            // PERF-ALLOW(alloc-under-lock): cold once-per-startup init
            g.push(format!("{id}"));
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::AllocUnderLock
    ));
}

// ============================================================================
// Rule 6d: inline-misuse (WARN)
// ============================================================================

#[test]
fn rule_inline_misuse() {
    assert_eq!(PerfRuleId::InlineMisuse.severity(), Severity::Warn);

    let bad_always = r#"
        #[inline(always)]
        fn small(x: u32) -> u32 { x + 1 }
    "#;
    assert!(has_rule(
        &lint(bad_always, &cold_shipped_crate()),
        PerfRuleId::InlineMisuse
    ));

    let mut big_inline = String::from("#[inline]\nfn big(mut x: u32) -> u32 {\n");
    for _ in 0..32 {
        big_inline.push_str("    x = x.wrapping_add(1);\n");
    }
    big_inline.push_str("    x\n}\n");
    assert!(has_rule(
        &lint(&big_inline, &cold_shipped_crate()),
        PerfRuleId::InlineMisuse
    ));

    // Negative: small `#[inline]` (<= 30 lines) and `#[inline(never)]`
    let good = r#"
        #[inline]
        fn ok(x: u32) -> u32 { x + 1 }

        #[inline(never)]
        fn cold_fn(x: u32) -> u32 { x + 2 }
    "#;
    assert!(!has_rule(
        &lint(good, &cold_shipped_crate()),
        PerfRuleId::InlineMisuse
    ));

    // Suppressed
    let suppressed = r#"
        // PERF-ALLOW(inline-misuse): proven hot dispatch trampoline
        #[inline(always)]
        fn small(x: u32) -> u32 { x + 1 }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::InlineMisuse
    ));
}

// ============================================================================
// Optional Deep Check Parsers (--asm, --llvm-lines, --type-sizes)
// ============================================================================

#[test]
fn optional_parsers_detect_bounds_checks_llvm_lines_and_type_sizes() {
    // --asm objdump parser
    let disasm = r#"
0000000000001230 <rk_meta_soa::table::HotMetaTable::select_into>:
    1240: e8 00 00 00 00  callq 1245 <core::panicking::panic_bounds_check>
0000000000001500 <rk_meta_soa::table::tests::test_helper>:
    1510: e8 00 00 00 00  callq 1515 <core::panicking::panic_bounds_check>
"#;
    let asm_hits = perf_lint::parse_objdump_bounds_checks(disasm, "rk-meta-soa");
    assert_eq!(asm_hits.len(), 1);
    assert_eq!(asm_hits[0].1, "panic_bounds_check");

    // --llvm-lines parser
    let llvm_out = r#"
  Lines                Copies               Function name
  -----                ------               -------------
  12000                (100%)   14 (100%)   (TOTAL)
   6200                (51.7%)   12 (85.7%) rk_metrics::encode::MetricWriter<S>::write_header
    400                ( 3.3%)    2 (14.3%) rk_metrics::encode::small
"#;
    let families = perf_lint::parse_llvm_lines_output(llvm_out);
    assert_eq!(families[0].0, "rk_metrics::encode::MetricWriter");
    assert_eq!(families[0].1, 6200);
    assert_eq!(families[0].2, 12);

    // --type-sizes parser
    let type_sizes_out = r#"
print-type-size type: `rk_meta_soa::BadRow`: 72 bytes, alignment: 8 bytes
print-type-size     field `.a`: 1 bytes
print-type-size     padding: 20 bytes
print-type-size type: `rk_meta_soa::BigError`: 48 bytes, alignment: 8 bytes
print-type-size type: `std::vec::Vec<u8>`: 24 bytes, alignment: 8 bytes
"#;
    let mut hot = BTreeSet::new();
    hot.insert("rk-meta-soa".to_owned());
    let ts_findings = perf_lint::parse_print_type_sizes(type_sizes_out, &hot);
    assert_eq!(ts_findings.len(), 2);
    assert!(ts_findings[0].message.contains("20 B padding"));
    assert!(ts_findings[0].message.contains("64 B cache line"));
    assert!(
        ts_findings[1]
            .message
            .contains("hot-crate Error type is 48 B (> 24 B)")
    );
}

// ============================================================================
// Hot-Crate Auto-Discovery, CLI Exit Codes, --strict, & Test Skipping
// ============================================================================

#[test]
fn hot_crate_auto_discovery_from_cargo_toml() {
    let manifest = r#"
[workspace]
members = ["crates/a", "crates/b", "crates/c", "crates/d"]

[profile.release]
opt-level = "s"

[profile.release.package."*"]
opt-level = 3

[profile.release.package.rk-alpha]
opt-level = 3

[profile.release.package."rk-beta"]
opt-level = "3"

[profile.release.package.rk-cold]
opt-level = "s"

[profile.release.package]
rk-gamma = { opt-level = 3 }
rk-delta = { opt-level = 2 }
"#;
    let hot = perf_lint::parse_hot_crates_from_cargo_toml(manifest);
    assert!(hot.contains("rk-alpha"));
    assert!(hot.contains("rk-beta"));
    assert!(hot.contains("rk-gamma"));
    assert!(!hot.contains("rk-cold"));
    assert!(!hot.contains("rk-delta"));
    assert!(!hot.contains("*"));
}

#[test]
fn live_workspace_passes_perf_lint_with_zero_errors() {
    let root = repo_root();
    let report = perf_lint::run_perf_lint(&PerfLintOptions {
        root: root.clone(),
        ..Default::default()
    })
    .expect("run perf-lint on live workspace");

    assert!(
        report.hot_crates.contains("rk-meta-soa")
            && report.hot_crates.contains("rk-metrics")
            && report.hot_crates.contains("rk-mvcc-cacher")
            && report.hot_crates.contains("rk-store-api"),
        "expected auto-discovered hot crates from Cargo.toml, got {:?}",
        report.hot_crates
    );
    assert_eq!(
        report.error_count(),
        0,
        "live workspace must have 0 perf-lint ERRORs:\n{}",
        report.format_summary()
    );
    assert!(report.is_ok(false));

    // Root AGENTS.md must exist, stay <= 80 lines, and produce 0 agents-md-line-budget warnings.
    let agents_md = fs::read_to_string(root.join("AGENTS.md")).expect("read root AGENTS.md");
    let agents_lines = agents_md.lines().count();
    assert!(
        agents_lines <= perf_lint::AGENTS_MD_MAX_LINES,
        "root AGENTS.md has {agents_lines} lines (must be <= {})",
        perf_lint::AGENTS_MD_MAX_LINES
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule == PerfRuleId::AgentsMdLineBudget),
        "live workspace AGENTS.md should have 0 agents-md-line-budget warnings"
    );
    // rk-metrics has both CountingAlloc tests and const size_of guards.
    assert!(
        !report.findings.iter().any(|f| f.crate_name == "rk-metrics"
            && matches!(
                f.rule,
                PerfRuleId::HotCrateMissingAllocTest | PerfRuleId::HotCrateMissingSizeGuard
            )),
        "rk-metrics should satisfy both hot-crate alloc-test and size-guard contract checks"
    );
    // rk-meta-soa has const size_of::<HotMetaRow>() == 64 in src/table.rs.
    assert!(
        !report.findings.iter().any(
            |f| f.crate_name == "rk-meta-soa" && f.rule == PerfRuleId::HotCrateMissingSizeGuard
        ),
        "rk-meta-soa should satisfy hot-crate-missing-size-guard"
    );

    // Also verify CLI exits 0 on live workspace
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--root"])
        .arg(&root)
        .output()
        .expect("run xtask perf-lint CLI");
    assert!(
        out.status.success(),
        "xtask perf-lint CLI must exit 0 on live workspace: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The spike exemption is an explicit allowlist: a crate merely *named* `*-spike`
/// is discovered, marked shipped, and its ERRORs block `perf-lint`.
#[test]
fn non_allowlisted_spike_named_crate_cannot_bypass_perf_lint() {
    assert!(perf_lint::is_phase0_spike("rk-runtime-spike"));
    assert!(perf_lint::is_phase0_spike("rk-apigen-spike"));
    for sneaky in [
        "rk-sneaky-spike",
        "rk-runtime-spike2",
        "spike",
        "rk-hot-spike",
        "",
    ] {
        assert!(!perf_lint::is_phase0_spike(sneaky), "{sneaky:?}");
    }

    let ws = TempWorkspace::new("sneaky-spike");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-sneaky-spike", "crates/rk-runtime-spike"]
"#,
    );
    let bad = "use std::collections::HashMap;\npub fn f() { let _m: HashMap<u64, u32> = HashMap::new(); }\n";
    for name in ["rk-sneaky-spike", "rk-runtime-spike"] {
        ws.write(
            &format!("crates/{name}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        );
        ws.write(&format!("crates/{name}/src/lib.rs"), bad);
    }

    let (crates, _) = perf_lint::discover_workspace(&ws.root).expect("discover");
    let names: Vec<&str> = crates.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        ["rk-sneaky-spike"],
        "only the allowlisted spike is skipped"
    );
    assert!(
        crates[0].is_shipped,
        "a non-allowlisted *-spike is a shipped crate"
    );

    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--root"])
        .arg(&ws.root)
        .output()
        .expect("run perf-lint");
    let report = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "rk-sneaky-spike ERRORs must block perf-lint:\n{report}"
    );
    assert!(report.contains("siphash-internal-key"), "{report}");
    assert!(report.contains("crate `rk-sneaky-spike`"), "{report}");
    assert!(!report.contains("crate `rk-runtime-spike`"), "{report}");
}

#[test]
fn cli_blocks_on_errors_allows_warns_by_default_and_fails_warns_with_strict() {
    // 1. WARN-only synthetic workspace: exit 0 by default, exit non-zero under --strict.
    let ws_warn = TempWorkspace::new("warn-strict");
    ws_warn.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-hot-demo", "crates/rk-apigen-spike"]

[profile.release.package.rk-hot-demo]
opt-level = 3
"#,
    );
    ws_warn.write(
        "crates/rk-hot-demo/Cargo.toml",
        "[package]\nname = \"rk-hot-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws_warn.write(
        "crates/rk-hot-demo/src/lib.rs",
        r#"
#[cfg(test)]
mod ext_tests;

pub struct NeedsGuard {
    pub x: Option<u32>,
}
"#,
    );
    // External `#[cfg(test)] mod ext_tests;` file containing ERRORs must be skipped!
    ws_warn.write(
        "crates/rk-hot-demo/src/ext_tests.rs",
        r#"
use std::collections::HashMap;
fn bad_in_ext_test() {
    let _m: HashMap<u64, u32> = HashMap::new();
}
"#,
    );
    // `tests/`, `examples/`, `benches/`, `build.rs`, and `rk-apigen-spike` with ERRORs must all be skipped!
    ws_warn.write(
        "crates/rk-hot-demo/tests/it.rs",
        "use std::collections::HashMap;\nfn f() { let _m: HashMap<u64, u32> = HashMap::new(); }\n",
    );
    ws_warn.write(
        "crates/rk-hot-demo/build.rs",
        "use std::collections::HashMap;\nfn main() { let _m: HashMap<u64, u32> = HashMap::new(); }\n",
    );
    ws_warn.write(
        "crates/rk-apigen-spike/Cargo.toml",
        "[package]\nname = \"rk-apigen-spike\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws_warn.write(
        "crates/rk-apigen-spike/src/lib.rs",
        "use std::collections::HashMap;\nfn f() { let _m: HashMap<u64, u32> = HashMap::new(); }\n",
    );

    // The hot-crate WARN ratchet is on by default and the synthetic hot crate
    // is absent from the baseline (= 0 allowed), so the default run blocks.
    let ratchet_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--root"])
        .arg(&ws_warn.root)
        .output()
        .expect("run perf-lint default");
    assert!(!ratchet_out.status.success());
    let ratchet_err = String::from_utf8_lossy(&ratchet_out.stderr);
    assert!(
        ratchet_err.contains("HOT-CRATE RATCHET")
            && ratchet_err.contains("`rk-hot-demo` [missing-size-assert]"),
        "{ratchet_err}"
    );

    let default_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--no-ratchet", "--root"])
        .arg(&ws_warn.root)
        .output()
        .expect("run perf-lint --no-ratchet");
    assert!(
        default_out.status.success(),
        "WARN-only workspace must exit 0 without the ratchet: {}",
        String::from_utf8_lossy(&default_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&default_out.stdout);
    assert!(stdout.contains("missed-int-niche"));
    assert!(stdout.contains("missing-size-assert"));
    assert!(stdout.contains("0 error(s)"));

    let strict_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--strict", "--root"])
        .arg(&ws_warn.root)
        .output()
        .expect("run perf-lint --strict");
    assert!(
        !strict_out.status.success(),
        "WARN-only workspace MUST fail under --strict"
    );

    // 2. ERROR synthetic workspace: exit non-zero even without --strict.
    let ws_err = TempWorkspace::new("error-blocking");
    ws_err.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-hot-err"]

[profile.release.package.rk-hot-err]
opt-level = 3
"#,
    );
    ws_err.write(
        "crates/rk-hot-err/Cargo.toml",
        "[package]\nname = \"rk-hot-err\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws_err.write(
        "crates/rk-hot-err/src/lib.rs",
        r#"
pub fn slow(xs: &[&str]) {
    for s in xs {
        let _owned = s.to_string();
    }
}
"#,
    );
    let err_out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--root"])
        .arg(&ws_err.root)
        .output()
        .expect("run perf-lint error workspace");
    assert!(
        !err_out.status.success(),
        "ERROR workspace must exit non-zero"
    );
    let stderr = String::from_utf8_lossy(&err_out.stderr);
    assert!(stderr.contains("hot-loop-alloc"));
}

#[test]
fn hot_crate_alloc_test_requires_decode_gate_for_pub_decoders() {
    let ws = TempWorkspace::new("decode-gate");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-hot-codec"]

[profile.release.package.rk-hot-codec]
opt-level = 3
"#,
    );
    ws.write(
        "crates/rk-hot-codec/Cargo.toml",
        "[package]\nname = \"rk-hot-codec\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.write(
        "crates/rk-hot-codec/src/lib.rs",
        r#"
pub struct Row { pub id: u64 }
const _: () = assert!(core::mem::size_of::<Row>() == 8);
pub fn encode_into(r: &Row, out: &mut Vec<u8>) { out.extend_from_slice(&r.id.to_le_bytes()); }
pub fn decode_into(raw: &[u8], r: &mut Row) { r.id = raw.len() as u64; }
pub const fn decode_len(raw: &[u8]) -> usize { raw.len() }
// PERF-ALLOW(hot-crate-missing-alloc-test): debug-only dump decoder
pub fn decode_debug(raw: &[u8]) -> usize { raw.len() }
pub(crate) fn decode_private(raw: &[u8]) -> usize { raw.len() }
#[cfg(test)]
mod tests {
    #[test]
    fn decode_len_alone() { assert_eq!(super::decode_len(b"x"), 1); }
}
"#,
    );
    // Encode-only gate: both public decoders are uncovered (one line each).
    ws.write(
        "crates/rk-hot-codec/tests/alloc.rs",
        "use std::alloc::GlobalAlloc;\nfn gate() { rk_hot_codec::encode_into(&r, &mut out); }\n",
    );
    let lint_ws = || {
        perf_lint::run_perf_lint(&PerfLintOptions {
            root: ws.root.clone(),
            ratchet: false,
            ..Default::default()
        })
        .expect("run perf-lint decode gate")
        .findings
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::HotCrateMissingAllocTest)
        .map(|f| (f.line, f.message))
        .collect::<Vec<_>>()
    };
    let missing = lint_ws();
    assert_eq!(missing.len(), 2, "{missing:?}");
    assert!(
        missing
            .iter()
            .any(|(l, m)| *l == 5 && m.contains("`decode_into`") && m.contains("warmed"))
    );
    assert!(
        missing
            .iter()
            .any(|(l, m)| *l == 6 && m.contains("`decode_len`"))
    );

    // A warmed decode-into gate (plus decode_len) clears it; the plain
    // `#[cfg(test)]` use of `decode_len` in src/ did not count on its own.
    ws.write(
        "crates/rk-hot-codec/tests/alloc.rs",
        "use std::alloc::GlobalAlloc;\nfn gate() { rk_hot_codec::encode_into(&r, &mut out); rk_hot_codec::decode_into(b\"x\", &mut warmed); rk_hot_codec::decode_len(b\"x\"); }\n",
    );
    let covered = lint_ws();
    assert!(covered.is_empty(), "{covered:?}");

    // A marker-name-only file (no counting allocator) counts only its
    // alloc-mentioning fns: a sibling round-trip test does not gate `decode_len`.
    ws.write(
        "crates/rk-hot-codec/tests/alloc.rs",
        "use std::alloc::GlobalAlloc;\nfn gate() { rk_hot_codec::decode_into(b\"x\", &mut warmed); }\n",
    );
    ws.write(
        "crates/rk-hot-codec/tests/suite.rs",
        "fn round_trip() { rk_hot_codec::decode_len(b\"x\"); }\nfn encode_is_zero_alloc() { measure_allocs(|| ()); }\n",
    );
    let marker_only = lint_ws();
    assert!(
        marker_only.len() == 1 && marker_only[0].1.contains("`decode_len`"),
        "{marker_only:?}"
    );
    ws.write(
        "crates/rk-hot-codec/tests/suite.rs",
        "fn round_trip() { rk_hot_codec::decode_len(b\"x\"); }\nfn decode_is_zero_alloc() { measure_allocs(|| rk_hot_codec::decode_len(b\"x\")); }\n",
    );
    assert!(lint_ws().is_empty());
}

#[test]
fn cli_write_baseline_renders_hot_crate_warn_counts() {
    let ws = TempWorkspace::new("write-baseline");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-hot-base", "crates/rk-cold-base"]

[profile.release.package.rk-hot-base]
opt-level = 3
"#,
    );
    for name in ["rk-hot-base", "rk-cold-base"] {
        ws.write(
            &format!("crates/{name}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        );
        ws.write(
            &format!("crates/{name}/src/lib.rs"),
            "pub struct A { pub x: u8 }\npub struct B { pub y: u8 }\n",
        );
    }
    ws.write("crates/xtask/src/.keep", "");
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--write-baseline", "--root"])
        .arg(&ws.root)
        .output()
        .expect("run perf-lint --write-baseline");
    assert!(
        out.status.success(),
        "--write-baseline must not apply the ratchet: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let baseline = fs::read_to_string(ws.root.join(perf_lint::HOT_WARN_BASELINE_PATH))
        .expect("baseline written");
    assert!(baseline.contains("pub const HOT_WARN_BASELINE: &[(&str, &str, usize)] = &["));
    assert!(baseline.contains("(\"rk-hot-base\", \"missing-size-assert\", 2),"));
    assert!(baseline.contains("(\"rk-hot-base\", \"hot-crate-missing-alloc-test\", 1),"));
    assert!(!baseline.contains("rk-cold-base"), "{baseline}");
}

// ============================================================================
// Advisory Contract Checks: hot-crate-missing-alloc-test,
//   hot-crate-missing-size-guard, agents-md-line-budget (WARN)
// ============================================================================

#[test]
fn advisory_contract_checks_alloc_test_size_guard_and_agents_md_budget() {
    assert_eq!(
        PerfRuleId::HotCrateMissingAllocTest.severity(),
        Severity::Warn
    );
    assert_eq!(
        PerfRuleId::HotCrateMissingSizeGuard.severity(),
        Severity::Warn
    );
    assert_eq!(PerfRuleId::AgentsMdLineBudget.severity(), Severity::Warn);

    // 1. Negative workspace: hot crate missing both alloc test and const size_of guard
    //    (runtime size_of call does NOT count as a compile-time assert), cold crate
    //    exempt from both, and missing root AGENTS.md.
    let ws_missing = TempWorkspace::new("contract-missing");
    ws_missing.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-hot-bare", "crates/rk-cold-bare"]

[profile.release.package.rk-hot-bare]
opt-level = 3
"#,
    );
    ws_missing.write(
        "crates/rk-hot-bare/Cargo.toml",
        "[package]\nname = \"rk-hot-bare\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws_missing.write(
        "crates/rk-hot-bare/src/lib.rs",
        "pub fn runtime_bytes() -> usize { core::mem::size_of::<u64>() }\n",
    );
    ws_missing.write(
        "crates/rk-cold-bare/Cargo.toml",
        "[package]\nname = \"rk-cold-bare\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws_missing.write("crates/rk-cold-bare/src/lib.rs", "pub fn cold() {}\n");

    let rep_missing = perf_lint::run_perf_lint(&PerfLintOptions {
        root: ws_missing.root.clone(),
        ..Default::default()
    })
    .expect("run perf-lint missing contracts");
    assert_eq!(rep_missing.error_count(), 0);
    // Hot-crate WARNs absent from the ratchet baseline (= 0 allowed) block.
    assert!(!rep_missing.is_ok(false));
    assert!(!rep_missing.is_ok(true));
    assert!(rep_missing.findings.iter().any(|f| {
        f.crate_name == "rk-hot-bare" && f.rule == PerfRuleId::HotCrateMissingAllocTest
    }));
    assert!(rep_missing.findings.iter().any(|f| {
        f.crate_name == "rk-hot-bare" && f.rule == PerfRuleId::HotCrateMissingSizeGuard
    }));
    assert!(
        !rep_missing
            .findings
            .iter()
            .any(|f| f.crate_name == "rk-cold-bare"),
        "cold crate must not trigger hot-crate contract warnings"
    );
    assert!(
        rep_missing
            .findings
            .iter()
            .any(|f| f.rule == PerfRuleId::AgentsMdLineBudget)
    );

    // 2. Oversized AGENTS.md (81 lines) still warns.
    let over_budget = "line\n".repeat(81);
    ws_missing.write("AGENTS.md", &over_budget);
    let rep_over = perf_lint::run_perf_lint(&PerfLintOptions {
        root: ws_missing.root.clone(),
        ..Default::default()
    })
    .expect("run perf-lint oversized AGENTS.md");
    assert!(
        rep_over
            .findings
            .iter()
            .any(|f| { f.rule == PerfRuleId::AgentsMdLineBudget && f.line == 81 })
    );

    // 3. Positive workspace: hot crate WITH const size_of guard + CountingAlloc test,
    //    and root AGENTS.md at exactly 80 lines -> zero contract warnings!
    let ws_ok = TempWorkspace::new("contract-ok");
    ws_ok.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-hot-good"]

[profile.release.package.rk-hot-good]
opt-level = 3
"#,
    );
    ws_ok.write(
        "crates/rk-hot-good/Cargo.toml",
        "[package]\nname = \"rk-hot-good\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws_ok.write(
        "crates/rk-hot-good/src/lib.rs",
        r#"
pub struct HotRow {
    pub id: u64,
}
const _: () = assert!(core::mem::size_of::<HotRow>() == 8);
"#,
    );
    ws_ok.write(
        "crates/rk-hot-good/tests/alloc.rs",
        r#"
use std::alloc::GlobalAlloc;
struct CountingAlloc;
"#,
    );
    let exact_80 = "line\n".repeat(80);
    ws_ok.write("AGENTS.md", &exact_80);

    let rep_ok = perf_lint::run_perf_lint(&PerfLintOptions {
        root: ws_ok.root.clone(),
        ..Default::default()
    })
    .expect("run perf-lint satisfied contracts");
    assert!(
        rep_ok.findings.is_empty(),
        "expected 0 findings on compliant hot crate + 80-line AGENTS.md, got: {:?}",
        rep_ok.findings
    );
    assert!(rep_ok.is_ok(true));
}

// ============================================================================
// System Rule 1: ban-unbounded-channels (clippy.toml disallowed-methods)
// ============================================================================

#[test]
fn rule_ban_unbounded_channels() {
    let root = repo_root();
    let clippy_toml = fs::read_to_string(root.join("clippy.toml")).expect("read clippy.toml");
    assert!(
        clippy_toml.contains("disallowed-methods"),
        "clippy.toml must configure `disallowed-methods`"
    );
    assert!(
        clippy_toml.contains("tokio::sync::mpsc::unbounded_channel"),
        "clippy.toml must ban tokio::sync::mpsc::unbounded_channel"
    );
    assert!(
        clippy_toml.contains("std::sync::mpsc::channel"),
        "clippy.toml must ban std::sync::mpsc::channel"
    );
    assert!(
        clippy_toml.contains("reason ="),
        "disallowed-methods entries must include clear reason strings"
    );

    let root_cargo = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    assert!(
        root_cargo.contains("disallowed_methods = \"deny\""),
        "root Cargo.toml must set `disallowed_methods = \"deny\"`"
    );
    let metrics_cargo = fs::read_to_string(root.join("crates/rk-metrics/Cargo.toml"))
        .expect("read crates/rk-metrics/Cargo.toml");
    assert!(
        metrics_cargo.contains("disallowed_methods = \"deny\""),
        "crates/rk-metrics/Cargo.toml must mirror `disallowed_methods = \"deny\"`"
    );

    // End-to-end check with clippy-driver when available: positive trigger, negative
    // bounded `sync_channel`, and explicit `#[allow(clippy::disallowed_methods)]`.
    let clippy_bin = std::env::var_os("RUSTC")
        .map(PathBuf::from)
        .and_then(|p| p.parent().map(|d| d.join("clippy-driver")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("clippy-driver"));
    if Command::new(&clippy_bin)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let ws = TempWorkspace::new("ban-unbounded-channels");
        let bad = ws.write(
            "bad.rs",
            "#![deny(clippy::disallowed_methods)]\npub fn f() { let _ = std::sync::mpsc::channel::<u32>(); }\n",
        );
        let good = ws.write(
            "good.rs",
            "#![deny(clippy::disallowed_methods)]\npub fn f() { let _ = std::sync::mpsc::sync_channel::<u32>(1); }\n",
        );
        let allowed = ws.write(
            "allowed.rs",
            "#![deny(clippy::disallowed_methods)]\n#[allow(clippy::disallowed_methods)]\npub fn f() { let _ = std::sync::mpsc::channel::<u32>(); }\n",
        );

        let run_clippy = |src: &Path, out: &str| {
            Command::new(&clippy_bin)
                .env("CLIPPY_CONF_DIR", &root)
                .args(["--edition=2024", "--crate-type=lib"])
                .arg(src)
                .arg("-o")
                .arg(ws.root.join(out))
                .output()
                .expect("run clippy-driver")
        };

        let bad_out = run_clippy(&bad, "bad.rlib");
        assert!(
            !bad_out.status.success(),
            "std::sync::mpsc::channel must be denied by clippy.toml"
        );
        let stderr = String::from_utf8_lossy(&bad_out.stderr);
        assert!(
            stderr.contains("std::sync::mpsc::channel"),
            "expected disallowed_methods diagnostic, got:\n{stderr}"
        );

        let good_out = run_clippy(&good, "good.rlib");
        assert!(
            good_out.status.success(),
            "bounded sync_channel must pass: {}",
            String::from_utf8_lossy(&good_out.stderr)
        );

        let allowed_out = run_clippy(&allowed, "allowed.rlib");
        assert!(
            allowed_out.status.success(),
            "explicit #[allow(clippy::disallowed_methods)] must suppress: {}",
            String::from_utf8_lossy(&allowed_out.stderr)
        );
    }
}

// ============================================================================
// System Rule 2: tokio-builder-uncapped (ERROR)
// ============================================================================

#[test]
fn rule_tokio_builder_uncapped() {
    assert_eq!(PerfRuleId::TokioBuilderUncapped.severity(), Severity::Error);

    // Positive: missing both, missing max_blocking_threads, missing worker_threads
    let missing_both = r#"
        fn start() {
            let _rt = tokio::runtime::Builder::new_multi_thread().enable_all().build();
        }
    "#;
    assert!(has_rule(
        &lint(missing_both, &cold_shipped_crate()),
        PerfRuleId::TokioBuilderUncapped
    ));

    let missing_blocking = r#"
        fn start() {
            let _rt = Builder::new_multi_thread().worker_threads(4).enable_all().build();
        }
    "#;
    assert!(has_rule(
        &lint(missing_blocking, &cold_shipped_crate()),
        PerfRuleId::TokioBuilderUncapped
    ));

    let missing_workers = r#"
        fn start() {
            let _rt = Builder::new_multi_thread().max_blocking_threads(16).build();
        }
    "#;
    assert!(has_rule(
        &lint(missing_workers, &cold_shipped_crate()),
        PerfRuleId::TokioBuilderUncapped
    ));

    // Negative: both `.worker_threads(` and `.max_blocking_threads(` explicitly chained
    let capped = r#"
        fn start() {
            let _rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .max_blocking_threads(16)
                .enable_all()
                .build();
        }
    "#;
    assert!(!has_rule(
        &lint(capped, &cold_shipped_crate()),
        PerfRuleId::TokioBuilderUncapped
    ));

    // Suppressed with non-empty reason (empty reason rejected)
    let empty_sup = r#"
        fn start() {
            // PERF-ALLOW(tokio-builder-uncapped):
            let _rt = Builder::new_multi_thread().build();
        }
    "#;
    assert!(has_rule(
        &lint(empty_sup, &cold_shipped_crate()),
        PerfRuleId::TokioBuilderUncapped
    ));

    let suppressed = r#"
        fn start() {
            // PERF-ALLOW(tokio-builder-uncapped): benchmark harness uses full machine threads
            let _rt = tokio::runtime::Builder::new_multi_thread().enable_all().build();
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::TokioBuilderUncapped
    ));

    // Skipped in #[cfg(test)]
    let in_test = r#"
        #[cfg(test)]
        mod tests {
            fn rt() { let _ = tokio::runtime::Builder::new_multi_thread().build(); }
        }
    "#;
    assert!(!has_rule(
        &lint(in_test, &cold_shipped_crate()),
        PerfRuleId::TokioBuilderUncapped
    ));
}

// ============================================================================
// System Rule 3: blocking-io-in-async (ERROR)
// ============================================================================

#[test]
fn rule_blocking_io_in_async() {
    assert_eq!(PerfRuleId::BlockingIoInAsync.severity(), Severity::Error);

    // Positive: std::fs::, std::thread::sleep, .sync_all(), .sync_data() in async fn
    let bad = r#"
        use std::fs;
        use std::thread;
        async fn serve(f: &std::fs::File) {
            let _ = std::fs::read("a");
            let _ = fs::write("b", b"x");
            std::thread::sleep(Duration::from_secs(1));
            thread::sleep(Duration::from_secs(1));
            let _ = f.sync_all();
            let _ = f.sync_data();
        }
    "#;
    let hits = lint(bad, &cold_shipped_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::BlockingIoInAsync)
        .count();
    assert_eq!(hits, 6, "all 6 blocking-io-in-async patterns must trigger");

    // Positive: async move block
    let bad_block = r#"
        fn spawn_bad() {
            let _fut = async move {
                let _ = std::fs::read_to_string("cfg.toml");
            };
        }
    "#;
    assert!(has_rule(
        &lint(bad_block, &cold_shipped_crate()),
        PerfRuleId::BlockingIoInAsync
    ));

    // Negative: sync fn, async tokio::fs::File::sync_all().await, spawn_blocking offload
    let safe = r#"
        fn sync_helper(f: &std::fs::File) {
            let _ = std::fs::read("a");
            std::thread::sleep(Duration::from_secs(1));
            let _ = f.sync_all();
        }

        async fn async_safe(tf: &tokio::fs::File) {
            let _ = tokio::fs::read("a").await;
            let _ = tf.sync_all().await;
            let _ = tf.sync_data().await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = std::fs::read("a");
                std::thread::sleep(Duration::from_secs(1));
            })
            .await;
        }
    "#;
    assert!(!has_rule(
        &lint(safe, &cold_shipped_crate()),
        PerfRuleId::BlockingIoInAsync
    ));

    // Suppressed both inline and on async fn
    let suppressed = r#"
        // PERF-ALLOW(blocking-io-in-async): one-time startup config load before serving
        async fn boot() {
            let _ = std::fs::read("boot.toml");
        }

        async fn flush(f: &std::fs::File) {
            // PERF-ALLOW(blocking-io-in-async): graceful shutdown drain
            let _ = f.sync_all();
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::BlockingIoInAsync
    ));
}

// ============================================================================
// System Rule 4: vec-front-shift (ERROR)
// ============================================================================

#[test]
fn rule_vec_front_shift() {
    assert_eq!(PerfRuleId::VecFrontShift.severity(), Severity::Error);

    let bad = r#"
        fn shift(v: &mut Vec<u32>) {
            let _ = v.remove(0);
            let _ = v.remove(0usize);
            v.insert(0, 42);
        }
    "#;
    let hits = lint(bad, &cold_shipped_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::VecFrontShift)
        .count();
    assert_eq!(hits, 3);

    // Negative: swap_remove(0), pop_front(), map.remove(&0), non-zero index
    let safe = r#"
        fn ok(v: &mut Vec<u32>, q: &mut VecDeque<u32>, m: &mut BTreeMap<u32, u32>) {
            let _ = v.swap_remove(0);
            let _ = q.pop_front();
            let _ = m.remove(&0);
            let _ = v.remove(1);
            v.insert(1, 99);
        }
    "#;
    assert!(!has_rule(
        &lint(safe, &cold_shipped_crate()),
        PerfRuleId::VecFrontShift
    ));

    // Suppressed for non-Vec map keyed by 0 (empty reason rejected)
    let empty_sup = r#"
        fn map_put(m: &mut BTreeMap<u32, u32>) {
            // PERF-ALLOW(vec-front-shift):
            m.insert(0, 1);
        }
    "#;
    assert!(has_rule(
        &lint(empty_sup, &cold_shipped_crate()),
        PerfRuleId::VecFrontShift
    ));

    let suppressed = r#"
        fn map_put(m: &mut BTreeMap<u32, u32>) {
            // PERF-ALLOW(vec-front-shift): BTreeMap keyed by u32 0, not a Vec
            m.insert(0, 1);
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::VecFrontShift
    ));

    // Skipped in #[cfg(test)]
    let in_test = r#"
        #[cfg(test)]
        mod tests {
            fn t(v: &mut Vec<u8>) { v.remove(0); v.insert(0, 1); }
        }
    "#;
    assert!(!has_rule(
        &lint(in_test, &cold_shipped_crate()),
        PerfRuleId::VecFrontShift
    ));
}

// ============================================================================
// System Rule 5: fast-polling-timer (WARN)
// ============================================================================

#[test]
fn rule_fast_polling_timer() {
    assert_eq!(PerfRuleId::FastPollingTimer.severity(), Severity::Warn);

    let bad = r#"
        async fn poll(us: u64) {
            let _iv = tokio::time::interval(Duration::from_millis(50));
            tokio::time::sleep(Duration::from_millis(10)).await;
            sleep(Duration::from_micros(500)).await;
            sleep(Duration::from_micros(us)).await;
            interval(Duration::from_nanos(100));
        }
    "#;
    let hits = lint(bad, &cold_shipped_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::FastPollingTimer)
        .count();
    assert_eq!(hits, 5);

    // Negative: >= 1s intervals/sleeps, Duration::from_secs, dynamic from_millis
    let safe = r#"
        async fn slow(ms: u64) {
            let _iv = tokio::time::interval(Duration::from_secs(10));
            tokio::time::sleep(Duration::from_millis(1000)).await;
            tokio::time::sleep(Duration::from_millis(2_500)).await;
            tokio::time::sleep(Duration::from_micros(1_000_000)).await;
            tokio::time::sleep(Duration::from_nanos(1_000_000_000)).await;
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    "#;
    assert!(!has_rule(
        &lint(safe, &cold_shipped_crate()),
        PerfRuleId::FastPollingTimer
    ));

    // Suppressed
    let suppressed = r#"
        async fn backoff() {
            // PERF-ALLOW(fast-polling-timer): transient accept error backoff
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::FastPollingTimer
    ));
}

// ============================================================================
// System Rule 6: spawn-in-loop (WARN)
// ============================================================================

#[test]
fn rule_spawn_in_loop() {
    assert_eq!(PerfRuleId::SpawnInLoop.severity(), Severity::Warn);

    let bad = r#"
        async fn fanout(xs: &[u32]) {
            for &x in xs {
                tokio::spawn(async move { let _ = x; });
            }
            let mut n = 0;
            while n < 4 {
                tokio::task::spawn(async {});
                n += 1;
            }
            loop {
                for _ in 0..2 {
                    tokio::spawn(async {});
                }
                break;
            }
        }
    "#;
    // Nested loop must emit exactly 1 finding (total 3 across the 3 spawn sites).
    let hits = lint(bad, &cold_shipped_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::SpawnInLoop)
        .count();
    assert_eq!(hits, 3);

    // Negative: spawn outside loop
    let outside = r#"
        fn start() {
            tokio::spawn(async {});
        }
    "#;
    assert!(!has_rule(
        &lint(outside, &cold_shipped_crate()),
        PerfRuleId::SpawnInLoop
    ));

    // Suppressed (both on spawn line and loop header)
    let suppressed = r#"
        async fn accept_loop() {
            loop {
                // PERF-ALLOW(spawn-in-loop): TCP accept loop spawns one task per connection
                tokio::spawn(async {});
                break;
            }
            // PERF-ALLOW(spawn-in-loop): fixed startup worker pool (4 workers)
            for _ in 0..4 {
                tokio::spawn(async {});
            }
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::SpawnInLoop
    ));
}

// ============================================================================
// System Rule 7: unbounded-os-thread-stack (WARN)
// ============================================================================

#[test]
fn rule_unbounded_os_thread_stack() {
    assert_eq!(
        PerfRuleId::UnboundedOsThreadStack.severity(),
        Severity::Warn
    );

    let bad = r#"
        use std::thread;
        fn launch() {
            std::thread::spawn(|| {});
            thread::spawn(|| {});
        }
    "#;
    let hits = lint(bad, &cold_shipped_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::UnboundedOsThreadStack)
        .count();
    assert_eq!(hits, 2);

    // Negative: explicit thread::Builder::new().stack_size(...).spawn(...) & Command::spawn()
    let safe = r#"
        use std::thread;
        fn launch() {
            let _ = thread::Builder::new()
                .name("wal".to_owned())
                .stack_size(256 * 1024)
                .spawn(|| {});
            let _ = std::process::Command::new("true").spawn();
        }
    "#;
    assert!(!has_rule(
        &lint(safe, &cold_shipped_crate()),
        PerfRuleId::UnboundedOsThreadStack
    ));

    // Suppressed
    let suppressed = r#"
        fn launch() {
            // PERF-ALLOW(unbounded-os-thread-stack): recursive parser needs default stack
            std::thread::spawn(|| {});
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &cold_shipped_crate()),
        PerfRuleId::UnboundedOsThreadStack
    ));
}

// ============================================================================
// System Rule 8: bytes-slice-retention (WARN)
// ============================================================================

#[test]
fn rule_bytes_slice_retention() {
    assert_eq!(PerfRuleId::BytesSliceRetention.severity(), Severity::Warn);

    let storage_crate = CrateMeta {
        name: "rk-wal".to_owned(),
        dir: PathBuf::from("crates/rk-wal"),
        is_hot: false,
        is_shipped: true,
    };
    let non_storage_crate = CrateMeta {
        name: "rk-stream".to_owned(),
        dir: PathBuf::from("crates/rk-stream"),
        is_hot: false,
        is_shipped: true,
    };

    let bad = r#"
        fn extract(buf: &Bytes, sub: &[u8]) -> (Bytes, Bytes) {
            (buf.slice(0..16), buf.slice_ref(sub))
        }
    "#;
    let hits = lint(bad, &storage_crate)
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::BytesSliceRetention)
        .count();
    assert_eq!(hits, 2);

    // Negative: non-storage crate is exempt
    assert!(!has_rule(
        &lint(bad, &non_storage_crate),
        PerfRuleId::BytesSliceRetention
    ));

    // Negative: detached via `.to_vec()`, `copy_from_slice`, or `.capacity()` check
    let safe = r#"
        fn detached_vec(buf: &Bytes) -> Bytes {
            Bytes::from(buf.slice(0..16).to_vec())
        }

        fn guarded_copy(buf: &Bytes) -> Bytes {
            if buf.len() > 64 {
                return Bytes::copy_from_slice(&buf[0..16]);
            }
            buf.slice(0..16)
        }

        fn guarded_capacity(buf: &Bytes) -> Bytes {
            if buf.capacity() > 4096 {
                return buf.slice(0..16);
            }
            buf.slice(0..16)
        }
    "#;
    assert!(!has_rule(
        &lint(safe, &storage_crate),
        PerfRuleId::BytesSliceRetention
    ));

    // Suppressed
    let suppressed = r#"
        fn view(buf: &Bytes) -> Bytes {
            // PERF-ALLOW(bytes-slice-retention): transient view dropped before frame returns
            buf.slice(0..16)
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &storage_crate),
        PerfRuleId::BytesSliceRetention
    ));
}

// ============================================================================
// System Rule 9: macro-and-log-bloat (WARN)
// ============================================================================

#[test]
fn rule_macro_and_log_bloat() {
    assert_eq!(PerfRuleId::MacroAndLogBloat.severity(), Severity::Warn);

    // Positive: serde derives + tracing::*!(...?...) in hot crate
    let bad = r#"
        use tracing::debug;

        #[derive(Debug, Serialize, Deserialize)]
        struct HotPayload { id: u64 }

        #[cfg_attr(feature = "json", derive(serde::Serialize))]
        struct CfgPayload { id: u64 }

        fn log_hot(pod: &HotPayload) {
            tracing::debug!(?pod, "scheduled");
            tracing::info!(pod = ?pod, "updated");
            tracing::trace!(?pod);
            tracing::warn!("pod={:?}", pod);
            tracing::error!(?pod, "failed");
            debug!(?pod, "imported");
        }
    "#;
    let hits = lint(bad, &hot_crate())
        .into_iter()
        .filter(|f| f.rule == PerfRuleId::MacroAndLogBloat)
        .count();
    assert_eq!(
        hits, 8,
        "2 serde derives + 6 tracing Debug logs must trigger"
    );

    // Negative: cold crate is exempt
    assert!(!has_rule(
        &lint(bad, &cold_shipped_crate()),
        PerfRuleId::MacroAndLogBloat
    ));

    // Negative: non-serde derives, scalar/Display tracing, try `?` operator, URL `?`
    let safe = r#"
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        struct HotRow { id: u64 }

        fn log_clean(id: u64, name: &str) -> Result<(), ()> {
            tracing::debug!(id, name = %name, "scheduled");
            tracing::info!(n = count()?, "counted");
            tracing::warn!("url=/api/v1/pods?watch=true");
            Ok(())
        }
    "#;
    assert!(!has_rule(
        &lint(safe, &hot_crate()),
        PerfRuleId::MacroAndLogBloat
    ));

    // Suppressed
    let suppressed = r#"
        // PERF-ALLOW(macro-and-log-bloat): cold diagnostic dump struct
        #[derive(Serialize, Deserialize)]
        struct Dump { id: u64 }

        fn log_sup(d: &Dump) {
            // PERF-ALLOW(macro-and-log-bloat): guarded behind cold error branch
            tracing::error!(?d, "fatal");
        }
    "#;
    assert!(!has_rule(
        &lint(suppressed, &hot_crate()),
        PerfRuleId::MacroAndLogBloat
    ));

    // Skipped in #[cfg(test)]
    let in_test = r#"
        #[cfg(test)]
        mod tests {
            #[derive(Serialize, Deserialize)]
            struct Fixture { id: u64 }
            fn t(f: &Fixture) { tracing::debug!(?f, "fixture"); }
        }
    "#;
    assert!(!has_rule(
        &lint(in_test, &hot_crate()),
        PerfRuleId::MacroAndLogBloat
    ));
}

#[test]
fn cli_enforces_new_blocking_system_rules_and_strict_advisories() {
    let ws = TempWorkspace::new("sys-rules-cli");
    ws.write(
        "Cargo.toml",
        r#"[workspace]
members = ["crates/rk-sys-err"]
"#,
    );
    ws.write(
        "crates/rk-sys-err/Cargo.toml",
        "[package]\nname = \"rk-sys-err\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    );
    ws.write(
        "crates/rk-sys-err/src/lib.rs",
        r#"
pub fn bad_rt() {
    let _ = tokio::runtime::Builder::new_multi_thread().build();
}
pub async fn bad_io() {
    let _ = std::fs::read("x");
}
pub fn bad_vec(v: &mut Vec<u8>) {
    let _ = v.remove(0);
}
"#,
    );

    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["perf-lint", "--root"])
        .arg(&ws.root)
        .output()
        .expect("run perf-lint on sys-rules-cli");
    assert!(!out.status.success(), "blocking system rules must fail CLI");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("tokio-builder-uncapped"));
    assert!(stderr.contains("blocking-io-in-async"));
    assert!(stderr.contains("vec-front-shift"));
}
