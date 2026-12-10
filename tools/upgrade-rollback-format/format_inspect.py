#!/usr/bin/env python3
"""Offline inspector for the on-disk store of `rustkube-server-single`.

Reads `<data-dir>/store/wal/seg-*.wal` (rk-wal format v2, plus v3 "large-frame"
segments that hold one record above 1 MiB; frames stay v2) and
`<data-dir>/store/checkpoints/checkpoint-*.chk` (rk-raft-store checkpoint v1/v2)
without the Rust code, so the upgrade/rollback gate can check on-disk integrity
and the format version recorded in every segment independently of the binary
under test. Layouts (pinned by `rk-wal`'s `golden_bytes_v2` and the committed
`crates/rk-raft-store/tests/format_golden/v2` fixture):

  segment block 0: "RKWS" | ver u8 | minor u8 | hdr_len u16 = 52 | epoch u64
                   | slot u32 | rsvd u32 | base_seq u64 | base_index u64
                   | segment_len u64 | crc32c(0..48) u32
  frame (4 KiB aligned): "RKWF" | ver u8 | flags u8 | hdr_len u16 = 48 | epoch u64
                   | seq u64 | first_index u64 | payload_len u32 | records u32
                   | frame_len u32 | crc32c(hdr[0..44] ++ payload) u32 | payload
  record prefix:   u32 LE = kind << 24 | len   (kind 1 entry, 2 hardstate, 3 checkpoint)
  checkpoint:      "RKCK" | version u16 | flags u16 | term u64 | applied_index u64
                   | current_rev u64 | compacted_rev u64 | entry_count u64 | ...
                   | crc32c(everything before) u32
"""

from __future__ import annotations

import os
import pathlib
import re
import struct
from dataclasses import dataclass, field

BLOCK = 4096
SEGMENT_MAGIC = b"RKWS"
FRAME_MAGIC = b"RKWF"
CHECKPOINT_MAGIC = b"RKCK"
WAL_FORMAT_VERSION = 2
# rk-wal `FORMAT_VERSION_LARGE`: a segment holding a frame above 1 MiB (up to
# 4 MiB), so pre-v3 readers refuse it instead of truncating at that frame.
WAL_FORMAT_VERSION_LARGE = 3
WAL_SEGMENT_VERSIONS = (WAL_FORMAT_VERSION, WAL_FORMAT_VERSION_LARGE)
CHECKPOINT_VERSIONS = (1, 2)
CHECKPOINT_WRITE_VERSION = 2
SEGMENT_HEADER_LEN = 52
FRAME_HEADER_LEN = 48
CHECKPOINT_HEADER_LEN = 48
RECORD_KINDS = (1, 2, 3)
SEGMENT_NAME = re.compile(r"^seg-(\d{4})\.wal$")
CHECKPOINT_NAME = re.compile(r"^checkpoint-(\d{20})\.chk$")


def _crc_table() -> list[int]:
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        table.append(c)
    return table


_TABLE = _crc_table()


def crc32c(data: bytes, crc: int = 0) -> int:
    """CRC32C (Castagnoli), the checksum of every rk-wal / rk-raft-store structure."""
    c = crc ^ 0xFFFFFFFF
    t = _TABLE
    for b in data:
        c = t[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


class FormatError(RuntimeError):
    """The on-disk store violates the format / integrity contract."""


@dataclass
class Segment:
    name: str
    slot: int
    version: int
    minor: int
    epoch: int
    base_seq: int
    base_index: int
    segment_len: int
    frames: int = 0
    records: int = 0
    next_seq: int = 0
    next_index: int = 0
    stop: str = ""
    kinds: dict[int, int] = field(default_factory=dict)


@dataclass
class Checkpoint:
    name: str
    index: int
    version: int
    flags: int
    term: int
    applied_index: int
    current_rev: int
    compacted_rev: int
    entry_count: int
    size: int


@dataclass
class StoreReport:
    segments: list[Segment]
    unused_slots: list[str]
    checkpoints: list[Checkpoint]

    @property
    def max_epoch(self) -> int:
        return max((s.epoch for s in self.segments), default=0)

    @property
    def durable_index(self) -> int:
        return self.segments[-1].next_index - 1 if self.segments else 0

    @property
    def first_index(self) -> int:
        return self.segments[0].base_index if self.segments else 1

    def summary(self) -> str:
        ck = ",".join(str(c.applied_index) for c in self.checkpoints) or "-"
        return (
            f"wal v{sorted({s.version for s in self.segments})} segments={len(self.segments)} "
            f"unused={len(self.unused_slots)} max_epoch={self.max_epoch} "
            f"index={self.first_index}..{self.durable_index} "
            f"records={sum(s.records for s in self.segments)} checkpoints=[{ck}] "
            f"ckpt_versions={sorted({c.version for c in self.checkpoints})}"
        )


def parse_segment_header(name: str, block: bytes) -> Segment | None:
    """None for an all-zero (unused) block; FormatError for anything not a valid v2 header."""
    if len(block) < SEGMENT_HEADER_LEN:
        raise FormatError(f"{name}: short segment header")
    if not any(block[:BLOCK]):
        return None
    if block[:4] != SEGMENT_MAGIC:
        raise FormatError(f"{name}: bad segment magic {block[:4]!r}")
    version, minor, hdr_len = block[4], block[5], struct.unpack_from("<H", block, 6)[0]
    if SEGMENT_HEADER_LEN <= hdr_len <= len(block):
        (crc,) = struct.unpack_from("<I", block, hdr_len - 4)
        if crc != crc32c(block[: hdr_len - 4]):
            raise FormatError(f"{name}: segment header CRC mismatch")
    if version not in WAL_SEGMENT_VERSIONS:
        raise FormatError(f"{name}: segment format version {version} (expected {WAL_SEGMENT_VERSIONS})")
    if hdr_len != SEGMENT_HEADER_LEN:
        raise FormatError(f"{name}: segment header length {hdr_len}")
    epoch, slot, _rsvd, base_seq, base_index, seg_len = struct.unpack_from("<QIIQQQ", block, 8)
    if min(epoch, base_seq, base_index) < 1:
        raise FormatError(f"{name}: zero epoch/base_seq/base_index")
    return Segment(name, slot, version, minor, epoch, base_seq, base_index, seg_len)


def _scan_frames(seg: Segment, image: bytes) -> None:
    """Walks the frames of one segment exactly like rk-wal recovery (first bad frame ends it)."""
    off, seq, index = BLOCK, seg.base_seq, seg.base_index
    seg.stop = "segment-full"
    while off + BLOCK <= len(image):
        hdr = image[off : off + FRAME_HEADER_LEN]
        if not any(hdr):
            seg.stop = "clean-end"
            break
        if hdr[:4] != FRAME_MAGIC:
            seg.stop = "bad-magic"
            break
        if hdr[4] != WAL_FORMAT_VERSION or hdr[5] != 0:
            raise FormatError(f"{seg.name}@{off}: frame version {hdr[4]} flags {hdr[5]}")
        (fhdr_len,) = struct.unpack_from("<H", hdr, 6)
        if fhdr_len != FRAME_HEADER_LEN:
            raise FormatError(f"{seg.name}@{off}: frame header length {fhdr_len}")
        epoch, fseq, first, plen, nrec, flen, crc = struct.unpack_from("<QQQIIII", hdr, 8)
        if flen % BLOCK or flen < BLOCK or off + flen > len(image) or FRAME_HEADER_LEN + plen > flen:
            seg.stop = "bad-length"
            break
        payload = image[off + FRAME_HEADER_LEN : off + FRAME_HEADER_LEN + plen]
        if crc != crc32c(payload, crc32c(hdr[:44])):
            seg.stop = "bad-crc"
            break
        if epoch != seg.epoch:
            seg.stop = "stale-epoch"
            break
        if fseq != seq or first != index:
            seg.stop = "chain-mismatch"
            break
        p, n = 0, 0
        while p < len(payload):
            (prefix,) = struct.unpack_from("<I", payload, p)
            kind, ln = prefix >> 24, prefix & 0xFFFFFF
            if kind not in RECORD_KINDS or p + 4 + ln > len(payload):
                raise FormatError(f"{seg.name}@{off}: CRC-valid frame with bad record kind {kind}")
            seg.kinds[kind] = seg.kinds.get(kind, 0) + 1
            p += 4 + ln
            n += 1
        if n != nrec:
            raise FormatError(f"{seg.name}@{off}: record count {n} != header {nrec}")
        seg.frames += 1
        seg.records += n
        seq, index = seq + 1, index + n
        off += flen
    seg.next_seq, seg.next_index = seq, index


def read_checkpoint(path: pathlib.Path) -> Checkpoint:
    raw = path.read_bytes()
    m = CHECKPOINT_NAME.match(path.name)
    if not m:
        raise FormatError(f"{path.name}: not a canonical checkpoint name")
    if len(raw) < CHECKPOINT_HEADER_LEN + 4:
        raise FormatError(f"{path.name}: truncated checkpoint")
    if raw[:4] != CHECKPOINT_MAGIC:
        raise FormatError(f"{path.name}: bad checkpoint magic")
    (crc,) = struct.unpack_from("<I", raw, len(raw) - 4)
    if crc != crc32c(raw[:-4]):
        raise FormatError(f"{path.name}: checkpoint CRC mismatch")
    version, flags = struct.unpack_from("<HH", raw, 4)
    # v2 flags bit 0 = CHECKPOINT_FLAG_TTLS (bounded TTL table suffix).
    if version not in CHECKPOINT_VERSIONS or (flags != 0 and not (version == 2 and flags == 1)):
        raise FormatError(f"{path.name}: checkpoint version {version} flags {flags:#x}")
    term, applied, cur, compacted, count = struct.unpack_from("<QQQQQ", raw, 8)
    index = int(m.group(1))
    if applied != index:
        raise FormatError(f"{path.name}: applied_index {applied} != file index {index}")
    if compacted > cur:
        raise FormatError(f"{path.name}: compacted_rev {compacted} > current_rev {cur}")
    pos = CHECKPOINT_HEADER_LEN
    end = len(raw) - 4
    prev_key: bytes | None = None
    for _ in range(count):
        if pos + 4 > end:
            raise FormatError(f"{path.name}: truncated entry key length")
        (klen,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        if pos + klen > end:
            raise FormatError(f"{path.name}: truncated entry key")
        key = raw[pos : pos + klen]
        pos += klen
        if prev_key is not None and prev_key >= key:
            raise FormatError(f"{path.name}: checkpoint keys not strictly ascending")
        prev_key = key
        if pos + 4 > end:
            raise FormatError(f"{path.name}: truncated entry value length")
        (vlen,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        if pos + vlen + 24 > end:
            raise FormatError(f"{path.name}: truncated entry value or revisions")
        pos += vlen + 24
    if flags == 1:
        if pos + 8 > end:
            raise FormatError(f"{path.name}: truncated checkpoint TTL table count")
        (ttl_count,) = struct.unpack_from("<Q", raw, pos)
        pos += 8
        if ttl_count == 0 or ttl_count > count:
            raise FormatError(f"{path.name}: invalid checkpoint TTL count {ttl_count}")
        prev_idx: int | None = None
        for _ in range(ttl_count):
            if pos + 12 > end:
                raise FormatError(f"{path.name}: truncated checkpoint TTL entry")
            idx, ttl_secs = struct.unpack_from("<QI", raw, pos)
            pos += 12
            if idx >= count or ttl_secs == 0:
                raise FormatError(f"{path.name}: invalid checkpoint TTL entry ({idx}, {ttl_secs})")
            if prev_idx is not None and prev_idx >= idx:
                raise FormatError(f"{path.name}: checkpoint TTL indices not strictly ascending")
            prev_idx = idx
    if pos != end:
        raise FormatError(f"{path.name}: trailing checkpoint bytes ({end - pos})")
    return Checkpoint(path.name, index, version, flags, term, applied, cur, compacted, count, len(raw))


def inspect_store(store_dir: pathlib.Path) -> StoreReport:
    """Validates `<store>/wal` + `<store>/checkpoints`; raises FormatError on any violation."""
    if store_dir.is_symlink() or not store_dir.is_dir():
        raise FormatError(f"{store_dir} missing or symlink")
    wal_dir, ck_dir = store_dir / "wal", store_dir / "checkpoints"
    if wal_dir.is_symlink() or not wal_dir.is_dir():
        # The committed rk-raft-store fixture uses `ckpt/`.
        raise FormatError(f"{wal_dir} missing or symlink")
    if ck_dir.is_symlink():
        raise FormatError(f"{ck_dir} must not be a symlink")
    if not ck_dir.exists() and ((store_dir / "ckpt").exists() or (store_dir / "ckpt").is_symlink()):
        ck_dir = store_dir / "ckpt"
    if ck_dir.is_symlink():
        raise FormatError(f"{ck_dir} must not be a symlink")
    segments: list[Segment] = []
    unused: list[str] = []
    seg_len = None
    for path in sorted(wal_dir.iterdir()):
        if path.name.startswith("."):
            continue
        m = SEGMENT_NAME.match(path.name)
        if not m or path.is_symlink() or not path.is_file():
            raise FormatError(f"unexpected WAL directory entry {path.name}")
        image = path.read_bytes()
        if seg_len is None:
            seg_len = len(image)
        if len(image) != seg_len:
            raise FormatError(f"{path.name}: length {len(image)} != {seg_len}")
        seg = parse_segment_header(path.name, image[:BLOCK])
        if seg is None:
            unused.append(path.name)
            continue
        if seg.slot != int(m.group(1)) or seg.segment_len != len(image):
            raise FormatError(f"{path.name}: header slot/length mismatch")
        _scan_frames(seg, image)
        segments.append(seg)
    segments.sort(key=lambda s: s.epoch)
    for prev, nxt in zip(segments, segments[1:]):
        if nxt.epoch <= prev.epoch or (nxt.base_seq, nxt.base_index) != (prev.next_seq, prev.next_index):
            raise FormatError(
                f"WAL chain break between {prev.name} (next {prev.next_seq}/{prev.next_index}) "
                f"and {nxt.name} (base {nxt.base_seq}/{nxt.base_index})"
            )
    slots = len(segments) + len(unused)
    for s in segments:
        # A recycled slot keeps the previous life's frames: the scan ends on a stale-epoch
        # frame, or on the middle of an old multi-block frame (no magic). A torn / corrupt
        # frame never survives a clean shutdown.
        allowed = {"segment-full", "clean-end", "stale-epoch"}
        if s.epoch > slots:
            allowed.add("bad-magic")
        if s.stop not in allowed:
            raise FormatError(f"{s.name}: frame scan stopped on {s.stop} (torn or corrupt frame)")
    checkpoints: list[Checkpoint] = []
    if ck_dir.is_dir():
        for path in sorted(ck_dir.iterdir()):
            if path.name.startswith(".") or path.name.endswith(".tmp"):
                continue
            if path.is_symlink() or not path.is_file():
                raise FormatError(f"unexpected checkpoint directory entry {path.name}")
            checkpoints.append(read_checkpoint(path))
    report = StoreReport(segments, unused, checkpoints)
    if checkpoints:
        floor = min(c.applied_index for c in checkpoints)
        if report.first_index > floor + 1:
            raise FormatError(f"WAL starts at {report.first_index}, above checkpoint floor {floor} + 1")
        if max(c.applied_index for c in checkpoints) > report.durable_index:
            raise FormatError("checkpoint above the durable WAL index")
    elif report.first_index != 1:
        raise FormatError(f"no checkpoint but WAL starts at {report.first_index}")
    return report


def newest_segment_path(store_dir: pathlib.Path) -> pathlib.Path:
    if store_dir.is_symlink() or not store_dir.is_dir():
        raise FormatError(f"{store_dir} missing or symlink")
    wal_dir = store_dir / "wal"
    if wal_dir.is_symlink() or not wal_dir.is_dir():
        raise FormatError(f"{wal_dir} missing or symlink")
    best: tuple[int, pathlib.Path] | None = None
    for path in sorted(wal_dir.glob("seg-*.wal")):
        if path.is_symlink() or not path.is_file():
            raise FormatError(f"unexpected WAL segment entry {path}")
        with open(path, "rb") as f:
            block = f.read(BLOCK)
        if block[:4] == SEGMENT_MAGIC:
            (epoch,) = struct.unpack_from("<Q", block, 8)
            if best is None or epoch > best[0]:
                best = (epoch, path)
    if best is None:
        raise FormatError("no activated WAL segment")
    return best[1]


def _open_rw_nofollow(path: pathlib.Path) -> int:
    if path.is_symlink():
        raise FormatError(f"refusing to rewrite symlink {path}")
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags)
    except OSError as e:
        raise FormatError(f"cannot open {path} for rewrite: {e}") from None


def rewrite_segment_header(path: pathlib.Path, *, version: int | None = None,
                           minor: int | None = None, reseal: bool = True,
                           flip_epoch_bit: bool = False) -> None:
    """Edits block 0 of a segment in place (fault injection for the negative boots)."""
    fd = _open_rw_nofollow(path)
    with os.fdopen(fd, "r+b") as f:
        block = bytearray(f.read(SEGMENT_HEADER_LEN))
        if version is not None:
            block[4] = version
        if minor is not None:
            block[5] = minor
        if flip_epoch_bit:
            block[9] ^= 0x01
        if reseal:
            struct.pack_into("<I", block, 48, crc32c(bytes(block[:48])))
        f.seek(0)
        f.write(block)
        f.flush()
        os.fsync(f.fileno())


def rewrite_checkpoint_header(path: pathlib.Path, *, version: int | None = None,
                              flags: int | None = None) -> None:
    fd = _open_rw_nofollow(path)
    with os.fdopen(fd, "r+b") as f:
        raw = bytearray(f.read())
        if version is not None:
            struct.pack_into("<H", raw, 4, version)
        if flags is not None:
            struct.pack_into("<H", raw, 6, flags)
        struct.pack_into("<I", raw, len(raw) - 4, crc32c(bytes(raw[:-4])))
        f.seek(0)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
