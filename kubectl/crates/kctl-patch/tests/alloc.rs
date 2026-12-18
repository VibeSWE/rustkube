//! Zero-allocation steady-state checks for pointer decoding and op classification.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl_dyndoc::ScratchBuf;
use kctl_patch::{PatchOp, classify_patch_op, parse_pointer, unescape_pointer_token_into};

struct CountingAlloc;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

struct CountingGuard {
    previous: bool,
}

impl CountingGuard {
    fn enter() -> Self {
        let previous = COUNTING.with(|flag| flag.replace(true));
        Self { previous }
    }
}

impl Drop for CountingGuard {
    fn drop(&mut self) {
        let _restored = COUNTING.try_with(|flag| flag.set(self.previous));
    }
}

// SAFETY: the counting allocator forwards allocation and deallocation directly
// to the system allocator without changing pointer validity or layout contracts.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.try_with(Cell::get).unwrap_or(false) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: forwarding to the system allocator with the caller's valid layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarding to the system allocator with the caller's valid pointer/layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

#[test]
fn warmed_scratch_pointer_decode_and_op_classification_allocate_zero() {
    let mut buf = ScratchBuf::new();
    let raw = "~0~1alpha.beta~0gamma~1delta~0~1~0~1~0~1";
    unescape_pointer_token_into(raw, &mut buf).expect("warm decode");
    assert_eq!(buf.as_str(), "~/alpha.beta~gamma/delta~/~/~/");

    let before = ALLOCS.load(Ordering::SeqCst);
    {
        let _guard = CountingGuard::enter();
        for _ in 0..512 {
            unescape_pointer_token_into(raw, &mut buf).expect("warm decode in loop");
            match classify_patch_op("replace") {
                Ok(PatchOp::Replace) => {}
                _ => panic!("classification changed"),
            }
            match classify_patch_op("move") {
                Ok(PatchOp::Move) => {}
                _ => panic!("classification changed"),
            }
            let mut token_count = 0usize;
            for segment in parse_pointer("/metadata/labels/tier").expect("valid pointer") {
                let token = segment.expect("borrowed token");
                match token.as_ref() {
                    "metadata" | "labels" | "tier" => token_count += 1,
                    _ => panic!("unexpected token"),
                }
            }
            assert_eq!(token_count, 3);
        }
    }
    let after = ALLOCS.load(Ordering::SeqCst);
    assert_eq!(before, after, "steady-state pointer decode allocated");
}
