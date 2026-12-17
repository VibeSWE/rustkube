//! Zero-allocation steady-state tests (`CountingAlloc` guardrail template).

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use kctl_dyndoc::ScratchBuf;
use kctl_stream::{
    ChannelId, ResizeEvent, WsOpcode, encode_resize_frame, encode_spdy_data_frame,
    encode_tar_header, encode_ws_client_frame,
};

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
fn warmed_ws_client_frame_encode_is_zero_alloc() {
    let mut out = ScratchBuf::with_capacity(512);
    let payload = [0x5Au8; 37];
    let mask = [0x11, 0x22, 0x33, 0x44];
    for _ in 0..2 {
        out.reset();
        encode_ws_client_frame(
            WsOpcode::Binary,
            true,
            mask,
            Some(ChannelId::Stdout),
            &payload,
            &mut out,
        );
    }
    let expected_len = out.len();
    assert_zero_allocs(|| {
        out.reset();
        encode_ws_client_frame(
            WsOpcode::Binary,
            true,
            mask,
            Some(ChannelId::Stdout),
            &payload,
            &mut out,
        );
        assert_eq!(out.len(), expected_len);
    });
}

#[test]
fn warmed_spdy_data_frame_encode_is_zero_alloc() {
    let mut out = ScratchBuf::with_capacity(512);
    let payload = [0x7Eu8; 64];
    for _ in 0..2 {
        out.reset();
        encode_spdy_data_frame(7, true, &payload, &mut out);
    }
    assert_zero_allocs(|| {
        out.reset();
        encode_spdy_data_frame(7, true, &payload, &mut out);
        assert_eq!(out.len(), 8 + payload.len());
    });
}

#[test]
fn warmed_resize_frame_encode_is_zero_alloc() {
    let mut out = ScratchBuf::with_capacity(128);
    let event = ResizeEvent {
        width: 120,
        height: 40,
    };
    for _ in 0..2 {
        out.reset();
        encode_resize_frame(event, &mut out);
    }
    assert_zero_allocs(|| {
        out.reset();
        encode_resize_frame(event, &mut out);
        assert_eq!(out.as_slice(), b"\x04{\"Width\":120,\"Height\":40}");
    });
}

#[test]
fn warmed_tar_header_encode_is_zero_alloc() {
    let mut out = ScratchBuf::with_capacity(2048);
    for _ in 0..2 {
        out.reset();
        encode_tar_header("usr/local/bin/tool", 4096, 0o755, false, &mut out)
            .expect("warm tar header");
    }
    assert_zero_allocs(|| {
        out.reset();
        encode_tar_header("usr/local/bin/tool", 4096, 0o755, false, &mut out)
            .expect("steady tar header");
        assert_eq!(out.len(), 512);
    });
}
