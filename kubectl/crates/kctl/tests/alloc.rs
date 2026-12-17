//! Zero-allocation steady-state tests (`CountingAlloc` guardrail template).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl::{Command, ScratchBuf, execute, parse_args};

struct CountingAlloc;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` while incrementing an atomic counter.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: Forwards `layout` unchanged to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwards the pointer/layout obtained from `System::alloc` to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn assert_zero_allocs(f: impl FnOnce()) {
    let before = ALLOCS.load(Ordering::SeqCst);
    f();
    let after = ALLOCS.load(Ordering::SeqCst);
    assert_eq!(
        after, before,
        "unexpected heap allocations on steady-state path"
    );
}

#[test]
fn static_argv_dispatch_and_warmed_scratch_are_zero_alloc() {
    let mut buf = ScratchBuf::new();
    buf.as_mut_vec().reserve(256);

    assert_zero_allocs(|| {
        let cmd = parse_args(&["version", "--client"]).expect("valid command");
        assert_eq!(cmd, Command::VersionClient);
        buf.reset();
        execute(cmd, buf.as_mut_vec()).expect("write to warmed scratch");
    });

    assert!(buf.as_slice().starts_with(b"Client Version: v"));
}
