//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** on steady-state `rk-meta-soa` hot paths (AGENTS.md template 5):
//!
//! * `SymbolTable::lookup` / `resolve`
//! * `HotMetaTable::get` (FxMixHash SwissTable point lookup)
//! * `HotMetaTable::select_into` (Bloom-accelerated SoA scan into a reused `Vec`)
//! * `label_bloom` / `bloom_may_match`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

use rk_meta_soa::{
    HotMetaTable, LabelSelector, ObjectMeta, SymbolTable, bloom_may_match, label_bloom,
};

struct CountingAlloc;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

#[inline]
fn record() {
    if let Ok(()) = COUNTING.try_with(|on| {
        if on.get() {
            if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
        }
    }) {}
}

#[allow(unsafe_code)]
// SAFETY: Delegates directly to `std::alloc::System` while counting only the
// current thread's allocations via const-initialized TLS.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Same layout contract as caller.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record();
        // SAFETY: Same layout contract as caller.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record();
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.realloc(p, l, new_size) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

struct CountingGuard;

impl CountingGuard {
    fn start() -> Self {
        ALLOCS.with(|c| c.set(0));
        COUNTING.with(|on| on.set(true));
        Self
    }
}

impl Drop for CountingGuard {
    fn drop(&mut self) {
        COUNTING.with(|on| on.set(false));
    }
}

fn assert_zero_allocs<R>(what: &str, f: impl FnOnce() -> R) -> R {
    let guard = CountingGuard::start();
    let out = black_box(f());
    let n = ALLOCS.with(Cell::get);
    drop(guard);
    assert_eq!(n, 0, "{what}: expected 0 steady-state allocs, got {n}");
    out
}

#[test]
fn steady_state_lookup_and_select_into_are_zero_alloc() {
    let mut syms = SymbolTable::new();
    let mut table = HotMetaTable::new();
    for i in 0..256u32 {
        let name = format!("pod-{i:04}");
        let tier = if i % 4 == 0 { "web" } else { "worker" };
        let labels = [("app", "demo"), ("tier", tier)];
        let meta = ObjectMeta {
            gvk: 1,
            namespace: "default",
            name: &name,
            labels: &labels,
            ..ObjectMeta::default()
        };
        assert!(table.upsert(&mut syms, &meta));
    }
    let sel = LabelSelector::parse("app=demo,tier=web").expect("valid selector");
    let mut out = Vec::with_capacity(256);

    // Warm up once before measuring steady-state allocations.
    let warm = table.select_into(&syms, Some(1), Some("default"), &sel, &mut out);
    assert_eq!(warm.matched, 64);

    assert_zero_allocs("SymbolTable::lookup + resolve", || {
        for _ in 0..64 {
            let id = syms.lookup(black_box("pod-0040")).expect("interned");
            assert_eq!(syms.resolve(id), Some("pod-0040"));
        }
    });

    assert_zero_allocs("HotMetaTable::get", || {
        for _ in 0..64 {
            let row = table
                .get(&syms, 1, black_box("default"), black_box("pod-0040"))
                .expect("present");
            assert_eq!(row.gvk, 1);
        }
    });

    assert_zero_allocs("HotMetaTable::select_into", || {
        for _ in 0..32 {
            let stats = table.select_into(&syms, Some(1), Some("default"), &sel, &mut out);
            assert_eq!(stats.matched, 64);
            assert_eq!(out.len(), 64);
        }
    });

    assert_zero_allocs("label_bloom + bloom_may_match", || {
        let b = label_bloom(black_box(&[("app", "demo"), ("tier", "web")]));
        assert!(bloom_may_match(b, sel.required_bloom()));
    });
}

#[test]
fn empty_selector_needs_no_allocations() {
    assert_zero_allocs("empty selector", || {
        LabelSelector::parse(black_box(" \t\r\n")).unwrap()
    });
}

#[test]
fn set_selector_display_needs_no_scratch_allocations() {
    use std::fmt::Write;
    let selector = LabelSelector::parse("env in (qa,prod,qa),tier notin (web,db)").unwrap();
    let mut output = String::with_capacity(64);
    assert_zero_allocs("set selector display", || {
        write!(&mut output, "{selector}").unwrap();
    });
    assert_eq!(output, "env in (prod,qa),tier notin (db,web)");
}
