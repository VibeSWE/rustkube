//! DO NOT LAND: negative control for RC16FA-01 round 3 on the round-2 head. The audit's exact
//! R2-1 and R2-2 images (copied from round 3's `tests_tail.rs`); both are expected to FAIL here.

use core::ops::{ControlFlow, Range};

use crate::engine::{EngineOptions, WalEngine};
use crate::error::WalErrorKind;
use crate::frame::{BLOCK, BatchBuf, FRAME_HEADER_LEN, WalRecordKind, peek_frame_header};
use crate::io::{BlockStore, Geometry, MemStore};
use crate::recovery::ChainBreakPolicy;

const REFUSE: ChainBreakPolicy = ChainBreakPolicy::Refuse;

fn mem(segment_len: u64, slots: u32) -> MemStore {
    MemStore::new(Geometry { segment_len, slots }).unwrap()
}

fn rec(i: u64, len: usize) -> Vec<u8> {
    (0..len).map(|j| (i as usize * 31 + j * 7) as u8).collect()
}

fn open_at<S: BlockStore>(store: S, compacted_index: u64) -> crate::Result<WalEngine<S>> {
    WalEngine::open(
        store,
        EngineOptions {
            chain_break: REFUSE,
            compacted_index,
        },
    )
}

fn commit_n<S: BlockStore>(eng: &mut WalEngine<S>, from: u64, n: u64, len: usize) {
    for i in from..from + n {
        let mut b = BatchBuf::new();
        assert!(b.push(WalRecordKind::Entry, &rec(i, len)));
        assert_eq!(eng.commit(&b).unwrap().first_index, i);
    }
}

struct TearStore {
    inner: MemStore,
    last: Option<(u32, u64, Vec<u8>)>,
}

impl TearStore {
    fn tear_last(mut self, landed: &[Range<usize>]) -> MemStore {
        let (slot, off, old) = self.last.take().expect("a write to tear");
        let img = self.inner.image_mut(slot).unwrap();
        let off = usize::try_from(off).unwrap();
        for (i, &b) in old.iter().enumerate() {
            if !landed.iter().any(|r| r.contains(&i)) {
                img[off + i] = b;
            }
        }
        self.inner
    }
}

impl BlockStore for TearStore {
    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }
    fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> crate::Result<()> {
        self.inner.read_at(slot, offset, buf)
    }
    fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> crate::Result<()> {
        let mut old = vec![0u8; data.len()];
        self.inner.read_at(slot, offset, &mut old)?;
        self.last = Some((slot, offset, old));
        self.inner.write_durable(slot, offset, data)
    }
}

fn foreign_frame_4() -> Vec<u8> {
    let mut other = open_at(mem(64 << 10, 3), 0).unwrap();
    commit_n(&mut other, 1, 4, 16);
    let slot = other.segments().last().unwrap().slot as usize;
    let f = other.store().images()[slot][4 * BLOCK..5 * BLOCK].to_vec();
    let h = peek_frame_header(&f).unwrap();
    assert_eq!((h.epoch, h.seq, h.first_index), (1, 4, 4));
    f
}

#[test]
fn negctl_r2_1_torn_final_write_carrying_another_wals_frame_truncates() {
    let nested = foreign_frame_4();
    let mut eng = open_at(
        TearStore {
            inner: mem(64 << 10, 3),
            last: None,
        },
        0,
    )
    .unwrap();
    commit_n(&mut eng, 1, 2, 500);
    let mut data = vec![0x11u8; BLOCK - FRAME_HEADER_LEN - 4];
    data.extend_from_slice(&nested);
    data.extend_from_slice(&[0x22; 100]);
    let mut b = BatchBuf::new();
    assert!(b.push(WalRecordKind::Entry, &data));
    assert_eq!(eng.commit(&b).unwrap().first_index, 3);
    let store = eng.into_store().tear_last(&[0..2 * BLOCK]);
    let eng =
        open_at(store, 0).unwrap_or_else(|e| panic!("NEGCTL R2-1: torn final write refused: {e}"));
    assert_eq!(eng.durable_index(), 2);
}

#[test]
fn negctl_r2_2_damaged_crc_then_a_seq_bit_flip_in_the_next_frame_refuses() {
    let mut eng = open_at(mem(64 << 10, 3), 0).unwrap();
    commit_n(&mut eng, 1, 3, 500);
    let slot = eng.segments().last().unwrap().slot;
    let mut store = eng.into_store();
    let img = store.image_mut(slot).unwrap();
    img[2 * BLOCK + 44] ^= 0x01;
    img[3 * BLOCK + 16] ^= 0x01;
    for (what, e) in [
        ("open", open_at(&mut store, 0).err()),
        (
            "open_checked",
            WalEngine::open_checked(&mut store, EngineOptions::default(), |_| {
                ControlFlow::Continue(())
            })
            .err(),
        ),
        (
            "open_read_only",
            WalEngine::open_read_only(&mut store, REFUSE).err(),
        ),
    ] {
        let e = e.unwrap_or_else(|| panic!("NEGCTL R2-2: {what} accepted the hidden frame 3"));
        assert_eq!(e.kind(), WalErrorKind::Corrupt, "{what}");
    }
}
