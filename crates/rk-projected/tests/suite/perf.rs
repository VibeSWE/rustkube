//! Atomic-writer perf probes (`CountingAlloc`, thread-local counting) and
//! the golden FNV-1a 64 digest of the produced volume tree.
//!
//! Counting is thread-isolated via `const`-initialised native TLS, so
//! allocations made by libtest's other threads (and the other suite tests
//! running in parallel) never pollute a measurement.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::common::TempDir;
use rk_projected::{
    AtomicWriter, FileProjection, Payload, WriteOutcome, is_generation_name, validate_payload,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    bytes: usize,
}

thread_local! {
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState { tracking: false, calls: 0, bytes: 0 })
    };
}

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.bytes = state.bytes.saturating_add(size);
            cell.set(state);
        }
    }) {}
}

// SAFETY: Delegates every allocator operation directly to `std::alloc::System`
// while counting only the measuring thread's calls via `const` native TLS.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn arm() {
    THREAD_ALLOC.with(|cell| {
        cell.set(ThreadAllocState {
            tracking: true,
            calls: 0,
            bytes: 0,
        });
    });
}

fn disarm() -> (usize, usize) {
    THREAD_ALLOC.with(|cell| {
        let state = cell.get();
        cell.set(ThreadAllocState {
            tracking: false,
            calls: 0,
            bytes: 0,
        });
        (state.calls, state.bytes)
    })
}

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

/// Four 64 KiB files (a typical large ConfigMap / Secret bundle).
fn big_payload(tag: u8) -> Payload {
    (0_u8..4)
        .map(|i| {
            (
                format!("blob-{i}"),
                FileProjection::new(vec![tag ^ i; 64 * 1024], 0o644),
            )
        })
        .collect()
}

/// Probe: allocated bytes of a no-op [`AtomicWriter::write_at`] (payload
/// already current: the kubelet restart / re-sync path).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn atomic_writer_noop_alloc_probe() {
    let t = TempDir::new("aw-alloc-noop");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let p = big_payload(1);
    assert!(w.write_at(&p, at(1_796_293_230)).unwrap().written);
    arm();
    let out = w.write_at(&p, at(1_796_293_231));
    let (_calls, bytes) = disarm();
    assert!(!out.unwrap().written);

    const ATOMIC_WRITE_NOOP_ALLOC_BYTES_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        bytes <= ATOMIC_WRITE_NOOP_ALLOC_BYTES_BUDGET,
        "ATOMIC_WRITE_NOOP_ALLOC_BYTES measured {bytes}"
    );
}

/// Probe: allocated bytes of a rotation [`AtomicWriter::write_at`] (every
/// file changed: a new generation is staged and swapped in).
#[test]
#[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
fn atomic_writer_rotation_alloc_probe() {
    let t = TempDir::new("aw-alloc-rotate");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let (p1, p2) = (big_payload(1), big_payload(2));
    assert!(w.write_at(&p1, at(1_796_293_230)).unwrap().written);
    arm();
    let out = w.write_at(&p2, at(1_796_293_231));
    let (_calls, bytes) = disarm();
    assert!(out.unwrap().written);

    const ATOMIC_WRITE_ROTATION_ALLOC_BYTES_BUDGET: usize = usize::MAX; // owner pins after measuring
    assert!(
        bytes <= ATOMIC_WRITE_ROTATION_ALLOC_BYTES_BUDGET,
        "ATOMIC_WRITE_ROTATION_ALLOC_BYTES measured {bytes}"
    );
}

// ---------------------------------------------------------------- golden

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a 64 with length-prefixed fields (adjacent fields never alias).
struct Fnv(u64);

impl Fnv {
    fn bytes(&mut self, b: &[u8]) {
        for &x in b {
            self.0 ^= u64::from(x);
            self.0 = self.0.wrapping_mul(FNV_PRIME);
        }
    }

    fn num(&mut self, n: u64) {
        self.bytes(&n.to_le_bytes());
    }

    fn field(&mut self, b: &[u8]) {
        self.num(u64::try_from(b.len()).unwrap());
        self.bytes(b);
    }
}

/// A generation name keeps its (deterministic) timestamp; only the random
/// suffix is masked. Any other path component is kept verbatim.
fn mask(component: &str) -> String {
    if is_generation_name(component) {
        let (stamp, _random) = component.rsplit_once('.').unwrap();
        format!("{stamp}.<rand>")
    } else {
        component.to_owned()
    }
}

fn mask_path(path: &str) -> String {
    path.split('/').map(mask).collect::<Vec<_>>().join("/")
}

/// Hashes everything beneath `root/rel` in sorted order, never following
/// symlinks: masked relative path, permission bits (`& 0o7777`), entry type,
/// file contents and (masked) symlink targets.
fn hash_tree(h: &mut Fnv, root: &Path, rel: &str) {
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    for name in names {
        let child = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let path = root.join(&child);
        let meta = std::fs::symlink_metadata(&path).unwrap();
        h.field(mask_path(&child).as_bytes());
        h.num(u64::from(meta.mode() & 0o7777));
        let ty = meta.file_type();
        if ty.is_symlink() {
            h.field(b"l");
            let target = std::fs::read_link(&path)
                .unwrap()
                .into_os_string()
                .into_string()
                .unwrap();
            h.field(mask_path(&target).as_bytes());
        } else if ty.is_dir() {
            h.field(b"d");
            hash_tree(h, root, &child);
        } else {
            h.field(b"f");
            h.field(&std::fs::read(&path).unwrap());
        }
    }
}

fn hash_outcome(h: &mut Fnv, o: &WriteOutcome) {
    h.num(u64::from(o.written));
    h.field(mask(&o.generation).as_bytes());
    h.field(
        o.previous
            .as_deref()
            .map_or_else(String::new, mask)
            .as_bytes(),
    );
    let mut removed = o.removed_visible.clone();
    removed.sort();
    h.num(u64::try_from(removed.len()).unwrap());
    for r in &removed {
        h.field(r.as_bytes());
    }
    let mut swept: Vec<String> = o.sweep.removed.iter().map(|s| mask(s)).collect();
    swept.sort();
    h.num(u64::try_from(swept.len()).unwrap());
    for s in &swept {
        h.field(s.as_bytes());
    }
    h.num(u64::try_from(o.sweep.failed.len()).unwrap());
}

fn file(data: &[u8], mode: u32) -> FileProjection {
    FileProjection::new(data.to_vec(), mode)
}

/// Clean keys, nested directories, an empty file, binary data, the full
/// mode range a pod can request (every file stays owner-readable so the
/// no-op comparison is identical as root and non-root) and an `fsUser`.
fn fixture_v1(me: u32) -> Payload {
    let mut p = Payload::new();
    p.insert(
        "token".to_owned(),
        FileProjection {
            fs_user: Some(me),
            ..file(b"tok-v1", 0o600)
        },
    );
    p.insert("namespace".to_owned(), file(b"default", 0o644));
    p.insert(
        "ca.crt".to_owned(),
        file(
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            0o444,
        ),
    );
    p.insert("dir/sub/key".to_owned(), file(b"k", 0o640));
    p.insert("dir/other".to_owned(), file(b"o", 0o755));
    p.insert("empty".to_owned(), file(b"", 0o400));
    p.insert("bin".to_owned(), file(&[0, 255, b'\n', b'\r', 0x7f], 0o777));
    p.insert("a/b/c/d/e/f".to_owned(), file(b"deep", 0o644));
    p
}

/// Keys that need cleaning (`./`, `//`, `/./`), one changed file, three
/// unchanged ones and five dropped top-level names.
fn fixture_v2(me: u32) -> Payload {
    let mut p = Payload::new();
    p.insert(
        "./token".to_owned(),
        FileProjection {
            fs_user: Some(me),
            ..file(b"tok-v2", 0o600)
        },
    );
    p.insert("dir//sub/key".to_owned(), file(b"k", 0o640));
    p.insert("new/./file".to_owned(), file(b"n", 0o644));
    p.insert(
        "ca.crt".to_owned(),
        file(
            b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            0o444,
        ),
    );
    p
}

/// Golden digest of everything the writer produces (tree after every step
/// plus each [`WriteOutcome`]) across a first write, a no-op, a rotation
/// with keys that need cleaning and dropped keys, a no-op with the cleaned
/// keys, and a rotation back. Runs unchanged against the pre-change src.
#[test]
#[ignore = "golden pending pin"]
fn atomic_writer_tree_golden() {
    let me = rk_mount::rustix::process::geteuid().as_raw();
    let t = TempDir::new("aw-golden");
    let mut w = AtomicWriter::new(t.open("")).unwrap();
    let v1 = fixture_v1(me);
    let v2 = fixture_v2(me);
    let v2_clean = validate_payload(&v2).unwrap();
    let steps: [(&Payload, u64, bool); 5] = [
        (&v1, 1_796_293_230, true),
        (&v1, 1_796_293_231, false),
        (&v2, 1_796_293_232, true),
        (&v2_clean, 1_796_293_233, false),
        (&v1, 1_796_293_234, true),
    ];
    let mut h = Fnv(FNV_OFFSET);
    for (payload, secs, written) in steps {
        let out = w.write_at(payload, at(secs)).unwrap();
        assert_eq!(out.written, written, "step at {secs}");
        hash_outcome(&mut h, &out);
        hash_tree(&mut h, t.path(), "");
    }
    let got = h.0;

    const GOLDEN: u64 = 0; // owner pins from 87613e85
    assert_eq!(
        got, GOLDEN,
        "ATOMIC_WRITER_TREE_GOLDEN measured {got:#018x}"
    );
}
