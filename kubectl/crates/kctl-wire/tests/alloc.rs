//! Zero-allocation steady-state tests (`CountingAlloc` guardrail template).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use kctl_dyndoc::ScratchBuf;
use kctl_wire::{
    JsonWatchDecoder, ProtoWatchDecoder, ProtoWriter, WatchEventType, decode_k8s_envelope,
    encode_k8s_envelope,
};

struct CountingAlloc;

thread_local! {
    /// Per thread, so tests running in parallel do not count each other's allocations.
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: Delegates directly to `std::alloc::System` while incrementing a per-thread counter.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.with(|count| count.set(count.get() + 1));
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
    let before = ALLOCS.get();
    f();
    let after = ALLOCS.get();
    assert_eq!(
        after, before,
        "unexpected heap allocations on steady-state path"
    );
}

#[test]
fn warmed_envelope_encode_and_decode_is_zero_alloc() {
    let mut out = ScratchBuf::with_capacity(512);
    let payload = [0x42u8; 256];
    for _ in 0..2 {
        out.reset();
        encode_k8s_envelope(
            "apps/v1",
            "Deployment",
            &payload,
            "application/json",
            &mut out,
        )
        .expect("warm encode");
        let envelope = decode_k8s_envelope(out.as_slice()).expect("warm decode");
        assert_eq!(envelope.api_version(), "apps/v1");
    }

    assert_zero_allocs(|| {
        out.reset();
        encode_k8s_envelope(
            "apps/v1",
            "Deployment",
            &payload,
            "application/json",
            &mut out,
        )
        .expect("steady encode");
        let envelope = decode_k8s_envelope(out.as_slice()).expect("steady decode");
        assert_eq!(envelope.kind(), "Deployment");
        assert_eq!(envelope.raw.len(), payload.len());
        assert_eq!(envelope.content_type, "application/json");
    });
}

fn build_proto_watch_frame(event_type: &str, raw: &[u8]) -> Vec<u8> {
    let mut extension = ScratchBuf::with_capacity(128);
    {
        let mut writer = ProtoWriter::new(&mut extension);
        writer.write_bytes_field(1, raw);
    }
    let mut event = ScratchBuf::with_capacity(128);
    {
        let mut writer = ProtoWriter::new(&mut event);
        writer.write_string_field(1, event_type);
        writer.write_bytes_field(2, extension.as_slice());
    }
    let Ok(len) = u32::try_from(event.len()) else {
        return Vec::new();
    };
    let mut frame = Vec::with_capacity(4 + event.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(event.as_slice());
    frame
}

#[test]
fn warmed_json_watch_decoder_is_zero_alloc() {
    const LINE: &[u8] =
        br#"{"type":"ADDED","object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}}"#;

    let mut decoder = JsonWatchDecoder::new();
    for _ in 0..2 {
        decoder.feed(LINE).expect("warm feed");
        decoder.feed(b"\n").expect("warm newline");
        let frame = decoder
            .next_frame()
            .expect("warm next")
            .expect("warm frame");
        assert_eq!(frame.event_type, WatchEventType::Added);
    }

    let mut line = Vec::with_capacity(LINE.len() + 1);
    line.extend_from_slice(LINE);
    line.push(b'\n');

    assert_zero_allocs(|| {
        decoder.feed(&line).expect("steady feed");
        let mut count = 0usize;
        decoder
            .drain_frames(|frame| {
                assert_eq!(frame.event_type, WatchEventType::Added);
                assert!(frame.object.starts_with(br#"{"apiVersion""#));
                count += 1;
            })
            .expect("steady drain");
        assert_eq!(count, 1);
    });
}

#[test]
fn warmed_proto_watch_decoder_is_zero_alloc() {
    let raw = br#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"web"}}"#;
    let frame = build_proto_watch_frame("MODIFIED", raw);

    let mut decoder = ProtoWatchDecoder::new();
    for _ in 0..2 {
        decoder.feed(&frame).expect("warm feed");
        let next = decoder
            .next_frame()
            .expect("warm next")
            .expect("warm frame");
        assert_eq!(next.event_type, WatchEventType::Modified);
    }

    assert_zero_allocs(|| {
        decoder.feed(&frame).expect("steady feed");
        let mut count = 0usize;
        decoder
            .drain_frames(|frame| {
                assert_eq!(frame.event_type, WatchEventType::Modified);
                assert_eq!(frame.object, raw);
                count += 1;
            })
            .expect("steady drain");
        assert_eq!(count, 1);
    });
}
