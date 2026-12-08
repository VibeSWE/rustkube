//! Checked-in `#[global_allocator]` (`CountingAlloc`) probe of the heap
//! allocations made by ONE steady-state Secret write ([`TransformerChain::encrypt`])
//! and read ([`TransformerChain::decrypt`]) through the local rk-aead provider and
//! the KMS v2 envelope provider (status fresh, DEK seed wrapped, DEK cache warm).
//!
//! Counting is thread-isolated via `const`-initialised native TLS, so allocations
//! made by libtest's other threads never pollute the measurement.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use bytes::Bytes;
use rk_crypto_kms::{
    AeadAlgorithm, KmsEnvelopeOptions, KmsProvider, LocalKms, SecretKey, Transformer,
    TransformerChain,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
}

thread_local! {
    /// Per-thread counter in `const`-initialised native TLS (no destructor, no
    /// lazy heap allocation).
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState { tracking: false, calls: 0 })
    };
}

#[inline]
fn record_alloc() {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            cell.set(state);
        }
    }) {}
}

// SAFETY: Delegates every allocator operation directly to `std::alloc::System`
// while counting only the measuring thread's calls via `const` native TLS.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc();
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Runs `f` and returns its result plus the allocator calls (alloc, alloc_zeroed,
/// realloc) the current thread made inside it.
fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let set_tracking = |on: bool| {
        THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            state.tracking = on;
            cell.set(state);
        });
    };
    let before = THREAD_ALLOC.with(Cell::get);
    set_tracking(true);
    let result = f();
    set_tracking(false);
    let after = THREAD_ALLOC.with(Cell::get);
    (result, after.calls.saturating_sub(before.calls))
}

const STORAGE_KEY: &[u8] = b"/registry/secrets/default/alloc-probe";

/// `(encrypt allocs, decrypt allocs)` of one steady-state round trip of a 4 KiB
/// Secret value through `chain`, after warm-up round trips (KMS `Status` poll, DEK
/// seed wrap, DEK cache insert).
fn steady_round_trip(chain: &TransformerChain) -> (usize, usize) {
    let plain = Bytes::from(vec![0x6B_u8; 4096]);
    for _ in 0..2 {
        let stored = chain.encrypt(STORAGE_KEY, &plain).unwrap();
        assert_eq!(chain.decrypt(STORAGE_KEY, &stored).unwrap().value, plain);
    }
    let (stored, enc) = measure_allocs(|| chain.encrypt(STORAGE_KEY, &plain).unwrap());
    let (back, dec) = measure_allocs(|| chain.decrypt(STORAGE_KEY, &stored).unwrap());
    assert_eq!(back.value, plain);
    assert!(!back.stale);
    (enc, dec)
}

/// crate-perf probe: heap allocator calls per steady-state Secret encrypt / decrypt
/// (rk-aead AES-256-GCM, and KMS v2 envelope over [`LocalKms`]).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // usize::MAX budgets until the owner pins them
fn secret_encrypt_decrypt_alloc_probe() {
    const AEAD_ENCRYPT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    const AEAD_DECRYPT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    const KMS_ENCRYPT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    const KMS_DECRYPT_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring

    let aead = TransformerChain::single(
        Transformer::aead(
            "probe",
            AeadAlgorithm::Aes256Gcm,
            SecretKey::from_bytes([0x42; 32]),
        )
        .unwrap(),
    );
    let (n, m) = steady_round_trip(&aead);
    assert!(
        n <= AEAD_ENCRYPT_ALLOCS_BUDGET,
        "AEAD_ENCRYPT_ALLOCS measured {n}"
    );
    assert!(
        m <= AEAD_DECRYPT_ALLOCS_BUDGET,
        "AEAD_DECRYPT_ALLOCS measured {m}"
    );

    let provider: Arc<dyn KmsProvider> = Arc::new(
        LocalKms::new(
            "key-v1",
            SecretKey::from_bytes([0x24; 32]),
            AeadAlgorithm::Aes256Gcm,
        )
        .unwrap(),
    );
    let kms = TransformerChain::single(
        Transformer::kms("probe-kms", provider, KmsEnvelopeOptions::default()).unwrap(),
    );
    let (n, m) = steady_round_trip(&kms);
    assert!(
        n <= KMS_ENCRYPT_ALLOCS_BUDGET,
        "KMS_ENCRYPT_ALLOCS measured {n}"
    );
    assert!(
        m <= KMS_DECRYPT_ALLOCS_BUDGET,
        "KMS_DECRYPT_ALLOCS measured {m}"
    );
}
