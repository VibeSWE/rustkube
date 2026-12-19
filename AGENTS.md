# RustKube Agent Rules (`cargo xtask` enforced)

## 1. Strict No-Markdown & No-Lean Rules (`cargo xtask doc-lint`)
- **Only** root `AGENTS.md` (`<= 80` lines), root `README.md`, and `dashboard/` Pages Markdown may be created/edited; historical `docs/**/*.md` files are frozen in place. Express contracts in Rust types, `const` asserts, tests, and `///` doc-comments.
- **No Lean code in this public repo**: never create, commit, or stage `.lean`, `.olean`, `.ilean`, `.llbc`, `.ullbc`, `lean-toolchain`, `lakefile.*`, `lake-manifest.json`, or `.lake/` here; keep all Lean 4 / Aeneas proofs in the private external repo (`/home/ajs/Projects/rustkube-kctl-lean`).

## 2. Hot vs. Cold Crate Boundary (`cargo xtask dep-lint`)
- Hot `opt-level = 3` kernels (`rk-meta-soa`, `rk-metrics`, `rk-mvcc-cacher`, `rk-wire`, `rk-wal`, `rk-scheduler-core`, `rk-authz-eval`, `rk-dns-wire`, `rk-cel`, `rk-dyndoc`, `rk-store-api`) MUST declare `[profile.release.package.<name>] opt-level = 3` in root `Cargo.toml`.
- Hot `opt-level = 3` Tier-0/1 kernels stay small, zero-async, minimal-dep: **never** pull `tokio`, `serde_json`, `regex`, `hyper`, `tonic`, `prost`, `reqwest`, or `clap` in normal deps; keep `#![deny(clippy::indexing_slicing)]`.

## 3. Code-First LLVM Performance Templates (`cargo xtask perf-lint`)

### (1) Hoisted-Bounds `chunks_exact` / Zipped Slice Loop (0 inner BCE, AVX2-friendly)
```rust
pub fn scan_mask(a: &[u64], b: &[u64], mask: u64, out: &mut [u64]) -> usize {
    let n = a.len().min(b.len()).min(out.len());
    let (Some(a), Some(b), Some(out)) = (a.get(..n), b.get(..n), out.get_mut(..n)) else { return 0; };
    let (ac, bc, mut oc) = (a.chunks_exact(4), b.chunks_exact(4), out.chunks_exact_mut(4));
    let (ar, br) = (ac.remainder(), bc.remainder());
    for ((x, y), o) in ac.zip(bc).zip(&mut oc) {
        for ((&vx, &vy), vo) in x.iter().zip(y).zip(o.iter_mut()) { *vo = (vx & mask) ^ vy; }
    }
    for ((&vx, &vy), vo) in ar.iter().zip(br).zip(oc.into_remainder()) { *vo = (vx & mask) ^ vy; }
    n
}
```

### (2) `#[cold] #[inline(never)]` + Boxed Error (`<= 24 B`)
```rust
#[derive(Debug)] pub struct Error(Box<ErrorInner>); // 8 B pointer; keep Error <= 24 B
#[derive(Debug)] struct ErrorInner { code: u16, detail: String }
#[cold] #[inline(never)] fn err_cold(code: u16, msg: impl Into<String>) -> Error { Error(Box::new(ErrorInner { code, detail: msg.into() })) }
```

### (3) Compile-Time `size_of` Guards (Hot Structs, Errors, Futures)
```rust
const _: () = assert!(core::mem::size_of::<HotRow>() <= 64);
const _: () = assert!(core::mem::size_of::<Error>() <= 24);
const _: () = assert!(core::mem::size_of::<MyFuture>() <= 512);
```

### (4) Reusable `ScratchBuf` (Drop/Shrink Capacity `> 64 KiB`)
```rust
pub struct ScratchBuf(Vec<u8>);
impl ScratchBuf {
    pub fn reset(&mut self) { self.0.clear(); if self.0.capacity() > 64 * 1024 { self.0 = Vec::new(); } }
}
```

### (5) `CountingAlloc` Zero-Alloc Steady-State Test (`tests/alloc.rs`)
```rust
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
struct CountingAlloc;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { ALLOCS.fetch_add(1, Ordering::Relaxed); unsafe { System.alloc(l) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { System.dealloc(p, l) } }
}
#[global_allocator] static A: CountingAlloc = CountingAlloc;
fn assert_zero_allocs(f: impl FnOnce()) { let b = ALLOCS.load(Ordering::SeqCst); f(); assert_eq!(ALLOCS.load(Ordering::SeqCst), b); }
```

### (6) Static `enum` / Slice-Kernel Dispatch (No Per-Item `&dyn Trait`)
```rust
pub enum FilterOp { Eq(u64), Mask(u64) }
pub fn apply_batch(op: FilterOp, xs: &[u64], hits: &mut Vec<u32>) {
    match op { // hoist branch outside the hot slice loop
        FilterOp::Eq(v) => for (i, &x) in xs.iter().enumerate() { if x == v { hits.push(i as u32); } },
        FilterOp::Mask(m) => for (i, &x) in xs.iter().enumerate() { if (x & m) == m { hits.push(i as u32); } },
    }
}
```

## 4. Fast Event-Driven & Forge-First Workflow (`gboat` / `forge` / `bun`)
- Start `ID=$(./scripts/gboat-new.sh)` in the background *before* reading/editing code; delta-sync via `./scripts/gboat-sync.sh "$ID"` (`< 5s`), and delete on exit (`gboat rm "$ID"`).
- **Forge exclusively everywhere**: run `./dev setup` on fresh hosts/VMs; use `./dev` (`forge`) for all dev, release, clippy, `xtask`, `verify-crate.sh`, and `ci-tier1.sh` runs (`FORGE_SOURCE=fork|upstream`, default `fork`). Reserve `cargo` strictly for MSRV (`1.87.0`), the Cargo-vs-Forge benchmark control, Cargo-only plugins, and manual `RUSTKUBE_DEV_TOOL=cargo`. Use `bun` for JS/TS (`console/`).
- **Event-driven PRs & zero polling**: use `watch_pull_request` / MCP PR tools instead of `gh run watch`, `gh pr checks --watch`, or `sleep`/`until` polling loops. Consolidate integration tests into 1–2 binaries per crate (`tests/suite/mod.rs`).
