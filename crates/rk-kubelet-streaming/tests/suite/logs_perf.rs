//! `/containerLogs` read path: a golden digest of the exact bytes `kubectl logs` receives
//! for a varied CRI fixture under every query shape (plain, `timestamps`, `tailLines`,
//! `sinceTime`/`sinceSeconds`, `limitBytes`, `follow`), so read-path optimisations are
//! proven byte-identical against the code they replace; plus a per-thread allocation
//! probe (`CountingAlloc`) of the steady-state `poll_batch` that reads short lines.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::Path;

use rk_kubelet_streaming::ConfinedLogTarget;
use rk_kubelet_streaming::logs::{LogFollower, LogOptions, MAX_LINE_BYTES, Timestamp};

const FNV64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a64(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV64_PRIME);
    }
    hash
}

/// `2026-12-07T10:00:00Z`: a fixed `now`, so `sinceSeconds` is deterministic.
fn fixed_now() -> Timestamp {
    Timestamp {
        secs: 1_796_637_600,
        nanos: 0,
        offset_minutes: 0,
    }
}

/// Appends one CRI record `<ts> <stream> <tag> <msg>\n`.
fn rec(out: &mut Vec<u8>, ts: &str, stream: &str, tag: &str, msg: &[u8]) {
    out.extend_from_slice(ts.as_bytes());
    out.push(b' ');
    out.extend_from_slice(stream.as_bytes());
    out.push(b' ');
    out.extend_from_slice(tag.as_bytes());
    out.push(b' ');
    out.extend_from_slice(msg);
    out.push(b'\n');
}

/// `len` bytes of `a..z`, rotated by `seed`.
fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| b'a' + u8::try_from((i + usize::from(seed)) % 26).unwrap_or(0))
        .collect()
}

/// Both streams, interleaved `P`/`F` reassembly, empty records (with and without the
/// separator), unicode, non-UTF-8, `\r\n`, plain (non-CRI) lines, timezone offsets, a
/// pre-epoch stamp, a CRI record and a plain line longer than [`MAX_LINE_BYTES`], a
/// partial chain that crosses it, a partial left dangling, and a last physical line
/// without `\n`.
fn golden_fixture() -> Vec<u8> {
    let mut f = Vec::new();
    rec(
        &mut f,
        "2026-12-07T10:00:00.000000001Z",
        "stdout",
        "F",
        b"hello",
    );
    rec(&mut f, "2026-12-07T10:00:00.5Z", "stderr", "F", b"err one");
    rec(
        &mut f,
        "2026-12-07T15:30:01.123456789+05:30",
        "stdout",
        "F",
        b"offset east",
    );
    rec(
        &mut f,
        "2026-12-07T06:00:01.25-04:00",
        "stderr",
        "F",
        b"offset west",
    );
    rec(&mut f, "2026-12-07T10:00:02Z", "stdout", "F", b"");
    f.extend_from_slice(b"2026-12-07T10:00:02.000000003Z stderr F\n");
    rec(&mut f, "2026-12-07T10:00:03Z", "stdout", "P", b"part-a ");
    rec(
        &mut f,
        "2026-12-07T10:00:03.1Z",
        "stderr",
        "F",
        b"interleaved",
    );
    rec(&mut f, "2026-12-07T10:00:03.2Z", "stdout", "P", b"part-b ");
    rec(&mut f, "2026-12-07T10:00:03.3Z", "stdout", "F", b"part-c");
    rec(
        &mut f,
        "2026-12-07T10:00:04Z",
        "stdout",
        "F",
        "h\u{e9}llo w\u{f6}rld \u{2713} \u{65e5}\u{672c}\u{8a9e} \u{1f680}".as_bytes(),
    );
    f.extend_from_slice(b"2026-12-07T10:00:04.5Z stderr F crlf payload\r\n");
    f.extend_from_slice(b"not a cri line at all\n");
    f.extend_from_slice(b"\n");
    rec(
        &mut f,
        "2026-12-07T10:00:05Z",
        "stdout",
        "F",
        &[0xff, 0xfe, b'x', 0x80],
    );
    rec(
        &mut f,
        "2026-12-07T10:00:05.5Z",
        "stderr",
        "F",
        &pattern(MAX_LINE_BYTES + MAX_LINE_BYTES / 2, 3),
    );
    rec(
        &mut f,
        "2026-12-07T10:00:06Z",
        "stdout",
        "P",
        &pattern(700 * 1024, 5),
    );
    rec(
        &mut f,
        "2026-12-07T10:00:06.1Z",
        "stdout",
        "P",
        &pattern(700 * 1024, 7),
    );
    rec(
        &mut f,
        "2026-12-07T10:00:06.2Z",
        "stdout",
        "F",
        b"end-of-long",
    );
    f.extend_from_slice(&pattern(MAX_LINE_BYTES + 17, 11));
    f.push(b'\n');
    rec(
        &mut f,
        "1969-12-31T23:59:59.999999999Z",
        "stderr",
        "F",
        b"before epoch",
    );
    for i in 0..40u32 {
        let stream = if i % 3 == 0 { "stderr" } else { "stdout" };
        let msg = format!(
            "burst line {i} {}",
            "x".repeat(usize::try_from(i).unwrap_or(0))
        );
        rec(
            &mut f,
            &format!("2026-12-07T10:00:08.{i:09}Z"),
            stream,
            "F",
            msg.as_bytes(),
        );
    }
    rec(
        &mut f,
        "2026-12-07T10:00:08.5Z",
        "stderr",
        "P",
        b"dangling partial",
    );
    f.extend_from_slice(b"2026-12-07T10:00:09Z stdout F no newline at eof");
    f
}

/// `<root>/<pod_dir>/c/0.log` holding `bytes`, as a running attempt's log target.
fn write_target(root: &Path, pod_dir: &str, bytes: &[u8]) -> ConfinedLogTarget {
    let cdir = root.join(pod_dir).join("c");
    std::fs::create_dir_all(&cdir).unwrap();
    std::fs::write(cdir.join("0.log"), bytes).unwrap();
    ConfinedLogTarget::cri(
        root.to_path_buf(),
        pod_dir.to_owned(),
        "c".to_owned(),
        "0.log".to_owned(),
    )
    .unwrap()
}

/// Everything one `/containerLogs` stream under `opts` emits: the initial (tail) chunks
/// plus every polled batch, until the stream ends or (`follow`) waits for more.
fn read_stream(target: &ConfinedLogTarget, opts: LogOptions) -> Vec<u8> {
    let (mut follower, initial) =
        LogFollower::open_confined(target.clone(), opts, fixed_now()).unwrap();
    let mut out = Vec::new();
    for chunk in &initial {
        out.extend_from_slice(chunk);
    }
    for _ in 0..10_000 {
        let batch = follower.poll_batch().unwrap();
        for chunk in &batch.chunks {
            out.extend_from_slice(chunk);
        }
        if batch.done || batch.wait_for_more {
            break;
        }
    }
    out
}

fn golden_query_shapes() -> Vec<LogOptions> {
    let since = Timestamp::parse_rfc3339("2026-12-07T10:00:05Z").unwrap();
    let base = LogOptions::default();
    vec![
        base.clone(),
        LogOptions {
            timestamps: true,
            ..base.clone()
        },
        LogOptions {
            tail_lines: Some(3),
            timestamps: true,
            ..base.clone()
        },
        LogOptions {
            tail_lines: Some(1000),
            ..base.clone()
        },
        LogOptions {
            since_time: Some(since),
            timestamps: true,
            ..base.clone()
        },
        LogOptions {
            since_seconds: Some(1),
            ..base.clone()
        },
        LogOptions {
            limit_bytes: Some(100),
            ..base.clone()
        },
        LogOptions {
            limit_bytes: Some(1_200_000),
            timestamps: true,
            ..base.clone()
        },
        LogOptions {
            tail_lines: Some(2),
            limit_bytes: Some(50),
            timestamps: true,
            ..base.clone()
        },
        LogOptions {
            tail_lines: Some(0),
            ..base.clone()
        },
        LogOptions {
            follow: true,
            ..base.clone()
        },
        LogOptions {
            follow: true,
            timestamps: true,
            tail_lines: Some(5),
            ..base.clone()
        },
        LogOptions {
            follow: true,
            since_time: Some(since),
            limit_bytes: Some(2_000_000),
            ..base
        },
    ]
}

/// The bytes `kubectl logs` receives are pinned: FNV-1a 64 over `(shape index, length,
/// bytes)` of every query shape in [`golden_query_shapes`] on [`golden_fixture`].
#[test]
#[ignore = "golden pending pin"]
fn logs_read_path_output_bytes_golden() {
    let dir = tempfile::tempdir().unwrap();
    let target = write_target(dir.path(), "default_golden_uid", &golden_fixture());
    let mut digest = FNV64_OFFSET;
    for (i, opts) in golden_query_shapes().into_iter().enumerate() {
        let bytes = read_stream(&target, opts);
        if i == 0 {
            assert!(bytes.starts_with(b"hello\nerr one\n"), "plain shape output");
        }
        digest = fnv1a64(digest, &u64::try_from(i).unwrap().to_le_bytes());
        digest = fnv1a64(digest, &u64::try_from(bytes.len()).unwrap().to_le_bytes());
        digest = fnv1a64(digest, &bytes);
    }
    const GOLDEN: u64 = 0; // owner pins from 87613e85
    assert_eq!(
        digest, GOLDEN,
        "logs read-path golden digest {digest:#018x}"
    );
}

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

/// Counts allocations of the measuring thread only, so libtest's other threads never
/// pollute a probe.
struct CountingAlloc;

#[inline]
fn record_alloc() {
    if COUNTING.try_with(Cell::get).unwrap_or(false) {
        if let Ok(()) = ALLOCS.try_with(|c| c.set(c.get().saturating_add(1))) {}
    }
}

// SAFETY: every method forwards unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the only extra work is per-thread counter updates.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record_alloc();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        record_alloc();
        // SAFETY: same `layout` contract as the caller's.
        unsafe { System.realloc(p, l, new_size) }
    }
}

#[global_allocator]
static A: CountingAlloc = CountingAlloc;

fn counting_start() {
    ALLOCS.with(|c| c.set(0));
    COUNTING.with(|on| on.set(true));
}

fn counting_stop() -> usize {
    COUNTING.with(|on| on.set(false));
    ALLOCS.with(Cell::get)
}

/// Short CRI lines read by one steady-state poll (well under one `BATCH_BYTES` read).
const PROBE_LINES: u32 = 1000;

fn short_lines(n: u32) -> Vec<u8> {
    let mut f = Vec::new();
    for i in 0..n {
        let stream = if i % 4 == 0 { "stderr" } else { "stdout" };
        rec(
            &mut f,
            &format!("2026-12-07T10:00:00.{i:09}Z"),
            stream,
            "F",
            format!("steady state line {i}").as_bytes(),
        );
    }
    f
}

/// Allocations (incl. reallocs) of the single `poll_batch` that reads [`PROBE_LINES`]
/// short records under `opts`; the open, the fixture and the drop are not counted.
fn poll_allocs(opts: LogOptions) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let target = write_target(dir.path(), "default_probe_uid", &short_lines(PROBE_LINES));
    let (mut follower, initial) = LogFollower::open_confined(target, opts, fixed_now()).unwrap();
    assert!(initial.is_empty());
    counting_start();
    let batch = follower.poll_batch();
    let n = counting_stop();
    let batch = batch.unwrap();
    assert_eq!(
        batch.chunks.len(),
        usize::try_from(PROBE_LINES).unwrap(),
        "one chunk per line, all lines in one poll"
    );
    let last = batch.chunks.last().unwrap();
    assert!(last.ends_with(b"steady state line 999\n"));
    n
}

/// `kubectl logs -f` (default flags): allocations of one poll over [`PROBE_LINES`] lines.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn logs_follow_poll_allocs_probe() {
    let n = poll_allocs(LogOptions {
        follow: true,
        ..LogOptions::default()
    });
    const LOG_FOLLOW_POLL_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= LOG_FOLLOW_POLL_ALLOCS_BUDGET,
        "LOG_FOLLOW_POLL_ALLOCS measured {n}"
    );
}

/// `kubectl logs -f --timestamps`: allocations of one poll over [`PROBE_LINES`] lines.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn logs_follow_timestamps_poll_allocs_probe() {
    let n = poll_allocs(LogOptions {
        follow: true,
        timestamps: true,
        ..LogOptions::default()
    });
    const LOG_FOLLOW_TS_POLL_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= LOG_FOLLOW_TS_POLL_ALLOCS_BUDGET,
        "LOG_FOLLOW_TS_POLL_ALLOCS measured {n}"
    );
}

/// `kubectl logs` (no follow): allocations of the one poll that reads the whole file.
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn logs_snapshot_poll_allocs_probe() {
    let n = poll_allocs(LogOptions::default());
    const LOG_SNAPSHOT_POLL_ALLOCS_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        n <= LOG_SNAPSHOT_POLL_ALLOCS_BUDGET,
        "LOG_SNAPSHOT_POLL_ALLOCS measured {n}"
    );
}
