#!/usr/bin/env python3
"""Phase-3 test-gate `test-crash-powerloss`: power-loss and crash-kill qualification.

Drives the shipped release `rustkube-server-single` binary (from `--bin-dir`) with
a durable fdatasync WAL (`--wal-fdatasync`; `--allow-volatile-wal` and
`--ephemeral` are refused) through deterministic crash-point injection:

  kill       N `SIGKILL` cycles (default 10; the graph exit criterion is 1000)
             under concurrent ConfigMap / Secret / Lease / Deployment writes.
             Every write intent and every HTTP 200/201 acknowledgement
             `(key, uid, rv, value_sha256)` is appended to an fsync'd oracle
             ledger before the next request and before `SIGKILL` is delivered.
             After every restart on the same `--data-dir`: zero acknowledged
             writes lost (exact UID + content digest, `rv >= acked_rv`),
             monotonic server list RV, exact `-SIGKILL` exit status, the WAL
             directory `flock` released, and zero orphan processes holding the
             data dir.
  watch      After the last recovery: Watch from the current RV streams the
             exact ADDED/MODIFIED/DELETED sequence of fresh CRUD writes with
             strictly increasing RVs, a Watch resumed from a pre-crash RV never
             replays events at or below it (or answers 410 Expired), fresh
             Secret CRUD succeeds, and `SIGTERM` exits 0 with the lock released.
  torn-tail  A deterministic torn trailing frame (only its first 4 KiB block of
             a 2-block rk-wal v2 frame) is written into the active segment
             after the last valid frame; restart must recover cleanly with all
             acknowledged writes intact and keep accepting writes.
  midfile    One byte inside the CRC-covered payload of a frame that is
             followed by valid frames (preferring an older segment) is flipped;
             the server must fail closed (non-zero exit, segment bytes left
             untouched) or recover every acknowledged write exactly. Serving a
             shorter history or different content is a FAIL.

The harness speaks the RustKube API with mTLS credentials parsed from
`<data-dir>/admin.kubeconfig`, verifies server identity (`/version`
`compiler == "rustc"` and `gitCommit == "rustkube"`), always cleans up every
child process and its run directory in `finally:`, and writes a structured JSON
report (`--report-out`). Exit status: 0 pass, 1 verification failure, 2 refusal
(safety / identity / usage). No host names, addresses, or credentials are
built in: everything runs against `127.0.0.1` beneath `--work-dir`.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import fcntl
import hashlib
import http.client
import json
import os
import pathlib
import queue
import random
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Any, Callable

NODE_ID = "test-crash-powerloss"
REPORT_SCHEMA = "rustkube.io/crash-powerloss-report/v1"
SERVER_BIN = "rustkube-server-single"
# Never passed to the server: power-loss qualification needs a durable WAL.
FORBIDDEN_SERVER_FLAGS = ("--allow-volatile-wal", "--ephemeral")
# Filesystems whose contents do not survive power loss.
VOLATILE_FSTYPES = frozenset({"tmpfs", "ramfs", "devtmpfs", "hugetlbfs"})
RUN_DIR_PREFIX = "rk-crash-powerloss-"
DEFAULT_NAMESPACE = "crash-powerloss"
PAYLOAD_ANNOTATION = "crash-powerloss.rustkube.io/payload"
SCENARIOS = ("kill", "watch", "torn-tail", "midfile")
EXPECTED_IDENTITY = {"compiler": "rustc", "gitCommit": "rustkube"}
TARGET_INJECTED_CRASHES = 1000
LOG_TAIL_BYTES = 2000

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_REFUSED = 2


class VerificationError(Exception):
    """A qualification check failed (exit 1)."""


class SafetyError(Exception):
    """The harness refused to run (volatile WAL, wrong server identity, bad input; exit 2)."""


def log(msg: str) -> None:
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] [crash-powerloss] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------------
# CRC32C (Castagnoli, reflected 0x82F63B78) — matches crates/rk-wal/src/crc32c.rs
# ---------------------------------------------------------------------------

CRC32C_POLY = 0x82F63B78


def _crc32c_table() -> list[int]:
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ CRC32C_POLY if c & 1 else c >> 1
        table.append(c)
    return table


_CRC_TABLE = _crc32c_table()


def crc32c(data: bytes, crc: int = 0) -> int:
    """CRC32C of `data`, continuing from a previous `crc32c` result `crc`."""
    c = crc ^ 0xFFFFFFFF
    table = _CRC_TABLE
    for b in data:
        c = table[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


# ---------------------------------------------------------------------------
# rk-wal on-disk format v2 (crates/rk-wal/src/frame.rs, pinned by golden_bytes_v2)
# ---------------------------------------------------------------------------

BLOCK = 4096
FRAME_HEADER_LEN = 48
SEGMENT_HEADER_LEN = 52
MAX_FRAME_BYTES = 1 << 20
FRAME_MAGIC = b"RKWF"
SEGMENT_MAGIC = b"RKWS"
FORMAT_VERSION = 2
REC_ENTRY = 1
REC_HARDSTATE = 2
REC_CHECKPOINT = 3
RECORD_KINDS = (REC_ENTRY, REC_HARDSTATE, REC_CHECKPOINT)
SEGMENT_NAME_RE = re.compile(r"^seg-(\d{4,})\.wal$")
# Bytes of the 2-block injected frame that reach the disk (first block only).
TORN_WRITE_BYTES = BLOCK
TORN_FRAME_PAYLOAD = 2 * BLOCK - FRAME_HEADER_LEN - 4 - 64


def align_up(n: int) -> int:
    return (n + BLOCK - 1) // BLOCK * BLOCK


def encode_records(records: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for kind, data in records:
        if kind not in RECORD_KINDS or len(data) >= (1 << 24):
            raise ValueError(f"invalid WAL record kind={kind} len={len(data)}")
        out += struct.pack("<I", (kind << 24) | len(data))
        out += data
    return bytes(out)


def count_records(payload: bytes) -> int | None:
    """Number of well-formed typed records in `payload`, or None if malformed."""
    at, n = 0, 0
    while at < len(payload):
        if at + 4 > len(payload):
            return None
        (prefix,) = struct.unpack_from("<I", payload, at)
        kind, length = prefix >> 24, prefix & 0xFFFFFF
        if kind not in RECORD_KINDS or at + 4 + length > len(payload):
            return None
        at += 4 + length
        n += 1
    return n


def iter_records(payload: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    while at + 4 <= len(payload):
        (prefix,) = struct.unpack_from("<I", payload, at)
        length = prefix & 0xFFFFFF
        out.append((prefix >> 24, payload[at + 4 : at + 4 + length]))
        at += 4 + length
    return out


def encode_frame(epoch: int, seq: int, first_index: int, records: list[tuple[int, bytes]]) -> bytes:
    payload = encode_records(records)
    frame_len = align_up(FRAME_HEADER_LEN + len(payload))
    if frame_len > MAX_FRAME_BYTES:
        raise ValueError(f"frame too large ({frame_len} bytes)")
    hdr = FRAME_MAGIC + struct.pack(
        "<BBHQQQIII", FORMAT_VERSION, 0, FRAME_HEADER_LEN, epoch, seq, first_index, len(payload), len(records), frame_len
    )
    crc = crc32c(payload, crc32c(hdr))
    out = hdr + struct.pack("<I", crc) + payload
    return out + b"\x00" * (frame_len - len(out))


def encode_segment_header(epoch: int, slot: int, base_seq: int, base_index: int, segment_len: int) -> bytes:
    hdr = SEGMENT_MAGIC + struct.pack(
        "<BBHQIIQQQ", FORMAT_VERSION, 0, SEGMENT_HEADER_LEN, epoch, slot, 0, base_seq, base_index, segment_len
    )
    out = hdr + struct.pack("<I", crc32c(hdr))
    return out + b"\x00" * (BLOCK - len(out))


@dataclasses.dataclass(frozen=True)
class SegmentHeader:
    epoch: int
    slot: int
    base_seq: int
    base_index: int
    segment_len: int


@dataclasses.dataclass(frozen=True)
class FrameInfo:
    offset: int
    seq: int
    first_index: int
    record_count: int
    payload_len: int
    frame_len: int


def decode_segment_header(block: bytes) -> SegmentHeader | None:
    if len(block) < SEGMENT_HEADER_LEN or block[:4] != SEGMENT_MAGIC:
        return None
    version, _rsvd, hdr_len, epoch, slot, _r2, base_seq, base_index, seg_len = struct.unpack_from("<BBHQIIQQQ", block, 4)
    (crc,) = struct.unpack_from("<I", block, 48)
    if version != FORMAT_VERSION or hdr_len != SEGMENT_HEADER_LEN or crc != crc32c(block[:48]):
        return None
    if epoch < 1 or base_seq < 1 or base_index < 1:
        return None
    return SegmentHeader(epoch, slot, base_seq, base_index, seg_len)


def decode_frame(buf: bytes, epoch: int, seq: int, index: int) -> tuple[FrameInfo | None, str]:
    """Validate the frame at the start of `buf` exactly like `rk_wal::frame::decode_frame`.

    Returns `(info, "ok")` or `(None, reason)` with reason one of `clean-end`,
    `truncated`, `bad-magic`, `bad-version`, `bad-length`, `bad-crc`,
    `stale-epoch`, `seq-mismatch`, `index-mismatch`, `bad-records`.
    """
    if len(buf) < FRAME_HEADER_LEN:
        return None, "truncated"
    hdr = buf[:FRAME_HEADER_LEN]
    if hdr[:4] != FRAME_MAGIC:
        return None, "clean-end" if not any(hdr) else "bad-magic"
    version, flags, hdr_len, f_epoch, f_seq, f_index, plen, nrec, flen, crc = struct.unpack_from("<BBHQQQIIII", hdr, 4)
    if version != FORMAT_VERSION:
        return None, "bad-version"
    if flags != 0 or hdr_len != FRAME_HEADER_LEN or flen > MAX_FRAME_BYTES or align_up(FRAME_HEADER_LEN + plen) != flen:
        return None, "bad-length"
    if len(buf) < flen:
        return None, "truncated"
    payload = buf[FRAME_HEADER_LEN : FRAME_HEADER_LEN + plen]
    if crc != crc32c(payload, crc32c(hdr[:44])):
        return None, "bad-crc"
    if f_epoch != epoch:
        return None, "stale-epoch"
    if f_seq != seq:
        return None, "seq-mismatch"
    if f_index != index:
        return None, "index-mismatch"
    if count_records(payload) != nrec:
        return None, "bad-records"
    return FrameInfo(0, f_seq, f_index, nrec, plen, flen), "ok"


@dataclasses.dataclass
class SegmentScan:
    path: pathlib.Path
    header: SegmentHeader
    frames: list[FrameInfo]
    end_offset: int
    stop_reason: str
    next_seq: int
    next_index: int


def scan_segment(path: pathlib.Path, read_payloads: list[tuple[int, bytes]] | None = None) -> SegmentScan | str:
    """Scan one segment; returns a SegmentScan, or `"unused"` / `"corrupt-header"`."""
    fd = os.open(path, os.O_RDONLY)
    try:
        block0 = os.pread(fd, BLOCK, 0)
        hdr = decode_segment_header(block0)
        if hdr is None:
            return "unused" if not any(block0) else "corrupt-header"
        size = os.fstat(fd).st_size
        seg_len = min(hdr.segment_len, size)
        frames: list[FrameInfo] = []
        off, seq, index = BLOCK, hdr.base_seq, hdr.base_index
        reason = "segment-full"
        while off < seg_len:
            head = os.pread(fd, FRAME_HEADER_LEN, off)
            flen = BLOCK
            if len(head) == FRAME_HEADER_LEN and head[:4] == FRAME_MAGIC:
                (announced,) = struct.unpack_from("<I", head, 40)
                if 0 < announced <= MAX_FRAME_BYTES:
                    flen = announced
            buf = os.pread(fd, min(flen, seg_len - off), off)
            info, why = decode_frame(buf, hdr.epoch, seq, index)
            if info is None:
                reason = why
                break
            frames.append(dataclasses.replace(info, offset=off))
            if read_payloads is not None:
                read_payloads.extend(iter_records(buf[FRAME_HEADER_LEN : FRAME_HEADER_LEN + info.payload_len]))
            off += info.frame_len
            seq += 1
            index += info.record_count
        return SegmentScan(path, hdr, frames, off, reason, seq, index)
    finally:
        os.close(fd)


def segment_paths(wal_dir: pathlib.Path) -> list[pathlib.Path]:
    return sorted(p for p in wal_dir.iterdir() if SEGMENT_NAME_RE.match(p.name) and p.is_file())


def scan_wal_dir(wal_dir: pathlib.Path) -> dict[str, Any]:
    """Recovery-order view of a WAL dir: valid segments by epoch, chain breaks, corrupt headers."""
    scans: list[SegmentScan] = []
    corrupt: list[str] = []
    for p in segment_paths(wal_dir):
        s = scan_segment(p)
        if isinstance(s, SegmentScan):
            scans.append(s)
        elif s == "corrupt-header":
            corrupt.append(p.name)
    scans.sort(key=lambda s: s.header.epoch)
    breaks: list[str] = []
    for prev, cur in zip(scans, scans[1:]):
        if cur.header.epoch == prev.header.epoch:
            breaks.append(f"duplicate epoch {cur.header.epoch} in {cur.path.name}")
        elif (cur.header.base_seq, cur.header.base_index) != (prev.next_seq, prev.next_index):
            breaks.append(
                f"{cur.path.name} starts at seq={cur.header.base_seq} index={cur.header.base_index}, "
                f"previous segment {prev.path.name} ends at seq={prev.next_seq} index={prev.next_index}"
            )
    return {"segments": scans, "corrupt_headers": corrupt, "chain_breaks": breaks}


def wal_summary(wal_dir: pathlib.Path) -> dict[str, Any]:
    v = scan_wal_dir(wal_dir)
    segs = v["segments"]
    return {
        "segments": [
            {
                "name": s.path.name,
                "epoch": s.header.epoch,
                "frames": len(s.frames),
                "end_offset": s.end_offset,
                "stop_reason": s.stop_reason,
                "next_index": s.next_index,
            }
            for s in segs
        ],
        "corrupt_headers": v["corrupt_headers"],
        "chain_breaks": v["chain_breaks"],
        "last_index": (segs[-1].next_index - 1) if segs else 0,
    }


def _pwrite_durable(path: pathlib.Path, offset: int, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        if os.pwrite(fd, data, offset) != len(data):
            raise VerificationError(f"short write injecting into {path.name}")
        os.fsync(fd)
    finally:
        os.close(fd)


def file_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def inject_torn_tail(wal_dir: pathlib.Path) -> dict[str, Any]:
    """Write the first block of a valid-looking 2-block frame after the active segment's last frame.

    The frame header (epoch, seq, first_index, lengths, CRC) is exactly what the
    writer would have produced for the next record, so recovery sees a frame torn
    mid-write (`bad-crc`), not garbage. File length is never changed.
    """
    view = scan_wal_dir(wal_dir)
    segs: list[SegmentScan] = view["segments"]
    if not segs:
        raise VerificationError(f"torn-tail: no activated WAL segment under {wal_dir}")
    active = segs[-1]
    frame = encode_frame(
        active.header.epoch,
        active.next_seq,
        active.next_index,
        [(REC_ENTRY, hashlib.sha256(b"rk-torn-tail").digest() * (TORN_FRAME_PAYLOAD // 32))],
    )
    if len(frame) != 2 * BLOCK:
        raise VerificationError(f"torn-tail: expected a 2-block frame, built {len(frame)} bytes")
    size_before = active.path.stat().st_size
    limit = min(active.header.segment_len, size_before)
    if active.end_offset + len(frame) > limit:
        raise VerificationError(f"torn-tail: no room after last frame in {active.path.name}")
    torn = frame[:TORN_WRITE_BYTES]
    _pwrite_durable(active.path, active.end_offset, torn)
    rescan = scan_segment(active.path)
    if active.path.stat().st_size != size_before:
        raise VerificationError("torn-tail: injection changed the segment length")
    if not isinstance(rescan, SegmentScan) or rescan.end_offset != active.end_offset or rescan.stop_reason != "bad-crc":
        raise VerificationError(f"torn-tail: injected frame was not detected as torn ({rescan!r})")
    return {
        "segment": active.path.name,
        "epoch": active.header.epoch,
        "offset": active.end_offset,
        "frame_len": len(frame),
        "written_bytes": len(torn),
        "frames_before": len(active.frames),
        "last_valid_index": active.next_index - 1,
        "detected_as": rescan.stop_reason,
    }


def inject_midfile_corruption(wal_dir: pathlib.Path, target: str = "older-segment") -> dict[str, Any]:
    """Flip one CRC-covered payload byte of a frame that has valid frames after it."""
    view = scan_wal_dir(wal_dir)
    segs: list[SegmentScan] = view["segments"]
    if view["chain_breaks"] or view["corrupt_headers"]:
        raise VerificationError(f"midfile: WAL already damaged before injection: {view['chain_breaks']}")
    older = [(s, f) for s in segs[:-1] for f in s.frames]
    active = [(s, f) for s in segs[-1:] for f in s.frames[:-1]]
    if target == "older-segment" and older:
        candidates, chosen_target = older, "older-segment"
    elif active:
        candidates, chosen_target = active, "active-segment"
    elif older:
        candidates, chosen_target = older, "older-segment"
    else:
        raise VerificationError("midfile: need at least one frame followed by another valid frame")
    seg, frame = candidates[len(candidates) // 2]
    if frame.payload_len > 0:
        offset = frame.offset + FRAME_HEADER_LEN + frame.payload_len // 2
    else:
        offset = frame.offset + 44  # the CRC field itself
    fd = os.open(seg.path, os.O_RDONLY)
    try:
        old = os.pread(fd, 1, offset)
    finally:
        os.close(fd)
    _pwrite_durable(seg.path, offset, bytes([old[0] ^ 0xFF]))
    rescan = scan_segment(seg.path)
    if not isinstance(rescan, SegmentScan) or rescan.end_offset != frame.offset or rescan.stop_reason != "bad-crc":
        raise VerificationError(f"midfile: corrupted frame still validates ({rescan!r})")
    later_frames = sum(1 for f in seg.frames if f.offset > frame.offset)
    later_segments = sum(1 for s in segs if s.header.epoch > seg.header.epoch)
    return {
        "target": chosen_target,
        "segment": seg.path.name,
        "frame_offset": frame.offset,
        "byte_offset": offset,
        "frame_first_index": frame.first_index,
        "later_frames_in_segment": later_frames,
        "later_segments": later_segments,
        "segment_sha256_after_injection": file_sha256(seg.path),
    }


# ---------------------------------------------------------------------------
# Kubernetes objects, digests, resourceVersions
# ---------------------------------------------------------------------------

# kind -> (API prefix, resource, apiVersion)
KINDS: dict[str, tuple[str, str, str]] = {
    "ConfigMap": ("/api/v1", "configmaps", "v1"),
    "Secret": ("/api/v1", "secrets", "v1"),
    "Lease": ("/apis/coordination.k8s.io/v1", "leases", "coordination.k8s.io/v1"),
    "Deployment": ("/apis/apps/v1", "deployments", "apps/v1"),
}


def collection_path(kind: str, ns: str) -> str:
    prefix, resource, _ = KINDS[kind]
    return f"{prefix}/namespaces/{ns}/{resource}"


def object_path(kind: str, ns: str, name: str) -> str:
    return f"{collection_path(kind, ns)}/{name}"


def object_key(kind: str, ns: str, name: str) -> str:
    return f"{kind}/{ns}/{name}"


def split_key(key: str) -> tuple[str, str, str]:
    kind, ns, name = key.split("/", 2)
    return kind, ns, name


def parse_rv(value: Any) -> int:
    """resourceVersions must be decimal for ordering checks (RustKube MVCC revisions are)."""
    if isinstance(value, str) and value.isdigit():
        return int(value)
    raise VerificationError(f"non-numeric resourceVersion {value!r}")


def build_object(kind: str, ns: str, name: str, gen: int, rng: random.Random) -> dict[str, Any]:
    payload = f"{name}:{gen}:{rng.getrandbits(64):016x}"
    meta = {"name": name, "namespace": ns, "annotations": {PAYLOAD_ANNOTATION: payload}, "labels": {"app": name}}
    _, _, api_version = KINDS[kind]
    obj: dict[str, Any] = {"apiVersion": api_version, "kind": kind, "metadata": meta}
    if kind == "ConfigMap":
        obj["data"] = {"payload": payload, "gen": str(gen)}
    elif kind == "Secret":
        obj["type"] = "Opaque"
        obj["data"] = {"payload": base64.b64encode(payload.encode()).decode()}
    elif kind == "Lease":
        obj["spec"] = {"holderIdentity": payload, "leaseDurationSeconds": 15 + gen % 30}
    elif kind == "Deployment":
        obj["spec"] = {
            "replicas": 0,
            "selector": {"matchLabels": {"app": name}},
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {"containers": [{"name": "c", "image": "registry.invalid/crash-powerloss:1"}]},
            },
        }
    else:
        raise ValueError(f"unsupported kind {kind}")
    return obj


def content_digest(kind: str, obj: dict[str, Any]) -> str:
    """sha256 over the fields the harness owns (never status, RV, or controller annotations)."""
    meta = obj.get("metadata") or {}
    owned: dict[str, Any] = {"payload": (meta.get("annotations") or {}).get(PAYLOAD_ANNOTATION)}
    if kind in ("ConfigMap", "Secret"):
        owned["data"] = obj.get("data") or {}
    elif kind == "Lease":
        spec = obj.get("spec") or {}
        owned["spec"] = {k: spec.get(k) for k in ("holderIdentity", "leaseDurationSeconds")}
    elif kind == "Deployment":
        owned["replicas"] = (obj.get("spec") or {}).get("replicas")
    canon = json.dumps(owned, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canon).hexdigest()


def verify_server_identity(version: Any) -> dict[str, Any]:
    if not isinstance(version, dict):
        raise SafetyError(f"/version did not return an object: {version!r}")
    for field, want in EXPECTED_IDENTITY.items():
        if version.get(field) != want:
            raise SafetyError(
                f"refusing non-RustKube server: /version {field}={version.get(field)!r} (expected {want!r})"
            )
    return {k: version.get(k) for k in ("gitVersion", "gitCommit", "compiler", "platform")}


# ---------------------------------------------------------------------------
# fsync'd oracle ledger of write intents and acknowledgements
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Ack:
    kind: str
    ns: str
    name: str
    uid: str
    rv: int
    digest: str
    gen: int
    cycle: int
    via: str = "response"


@dataclasses.dataclass
class Intent:
    op: str
    digest: str
    gen: int
    base_rv: int


class OracleLedger:
    """Append-only JSON-lines ledger; every record is fsync'd before the call returns.

    `acked[key]` is the latest acknowledged state per key; `pending[key]` is a
    write sent but not (yet) acknowledged — it may or may not be durable.
    """

    def __init__(self, path: pathlib.Path | None) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._fd: int | None = None
        if path is not None:
            self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.acked: dict[str, Ack] = {}
        self.pending: dict[str, Intent] = {}
        self.gens: dict[str, int] = {}
        self.max_acked_rv = 0
        self.total_acks = 0
        self.ack_rv_regressions: list[dict[str, Any]] = []

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def _append(self, rec: dict[str, Any]) -> None:
        if self._fd is None:
            return
        line = (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode()
        os.write(self._fd, line)
        os.fsync(self._fd)

    def next_gen(self, key: str) -> int:
        with self._lock:
            g = self.gens.get(key, 0) + 1
            self.gens[key] = g
            return g

    def record_intent(self, key: str, op: str, digest: str, gen: int, base_rv: int, cycle: int) -> None:
        with self._lock:
            self._apply_intent(key, Intent(op, digest, gen, base_rv))
            self._append({"t": "intent", "key": key, "op": op, "digest": digest, "gen": gen, "base_rv": base_rv, "cycle": cycle})

    def _apply_intent(self, key: str, it: Intent) -> None:
        self.pending[key] = it
        self.gens[key] = max(self.gens.get(key, 0), it.gen)

    def record_ack(self, key: str, ack: Ack) -> None:
        with self._lock:
            self._apply_ack(key, ack)
            self._append({"t": "ack", "key": key, **dataclasses.asdict(ack)})

    def _apply_ack(self, key: str, ack: Ack) -> None:
        prev = self.acked.get(key)
        if prev is not None and ack.rv < prev.rv:
            self.ack_rv_regressions.append({"key": key, "previous_rv": prev.rv, "rv": ack.rv})
        self.acked[key] = ack
        self.pending.pop(key, None)
        self.gens[key] = max(self.gens.get(key, 0), ack.gen)
        self.max_acked_rv = max(self.max_acked_rv, ack.rv)
        self.total_acks += 1

    def record_clear(self, key: str, reason: str) -> None:
        with self._lock:
            self.pending.pop(key, None)
            self._append({"t": "clear", "key": key, "reason": reason})

    def record_event(self, event: str, **fields: Any) -> None:
        with self._lock:
            self._append({"t": event, "acked_keys": len(self.acked), "total_acks": self.total_acks, **fields})

    def snapshot(self) -> tuple[dict[str, Ack], dict[str, Intent]]:
        with self._lock:
            return dict(self.acked), dict(self.pending)

    @classmethod
    def load(cls, path: pathlib.Path) -> "OracleLedger":
        """Rebuild state from a ledger file (read-only: the result does not append)."""
        led = cls(None)
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                rec = json.loads(line)
                t, key = rec.get("t"), rec.get("key")
                if t == "intent":
                    led._apply_intent(key, Intent(rec["op"], rec["digest"], rec["gen"], rec["base_rv"]))
                elif t == "ack":
                    fields = {f.name: rec[f.name] for f in dataclasses.fields(Ack)}
                    led._apply_ack(key, Ack(**fields))
                elif t == "clear":
                    led.pending.pop(key, None)
        return led


# ---------------------------------------------------------------------------
# Recovery verdicts (pure; unit-tested)
# ---------------------------------------------------------------------------

VERDICT_OK = "ok"
VERDICT_ADOPTED = "adopted-pending"
VERDICT_NOT_APPLIED = "pending-not-applied"
VERDICT_LOST = "lost"
VERDICT_UID = "uid-mismatch"
VERDICT_RV_REGRESSION = "rv-regression"
VERDICT_CONTENT = "content-mismatch"
VERDICT_STATUS = "unexpected-status"
VIOLATIONS = frozenset({VERDICT_LOST, VERDICT_UID, VERDICT_RV_REGRESSION, VERDICT_CONTENT, VERDICT_STATUS})


def classify_key(kind: str, acked: Ack | None, pending: Intent | None, status: int, obj: Any) -> tuple[str, dict[str, Any]]:
    """Classify one key read back from the server against the oracle."""
    if status == 404:
        if acked is not None:
            return VERDICT_LOST, {"acked_rv": acked.rv, "acked_uid": acked.uid}
        return VERDICT_NOT_APPLIED, {}
    if status != 200 or not isinstance(obj, dict):
        return VERDICT_STATUS, {"status": status}
    meta = obj.get("metadata") or {}
    uid = meta.get("uid")
    rv = parse_rv(meta.get("resourceVersion"))
    digest = content_digest(kind, obj)
    detail = {"uid": uid, "rv": rv, "digest": digest}
    if acked is None:
        if pending is not None and digest == pending.digest:
            return VERDICT_ADOPTED, detail
        return VERDICT_CONTENT, {**detail, "pending_digest": pending.digest if pending else None}
    detail.update(acked_uid=acked.uid, acked_rv=acked.rv, acked_digest=acked.digest)
    if uid != acked.uid:
        return VERDICT_UID, detail
    if rv < acked.rv:
        return VERDICT_RV_REGRESSION, detail
    if digest == acked.digest:
        return VERDICT_OK, detail
    if pending is not None and digest == pending.digest and rv > acked.rv:
        return VERDICT_ADOPTED, detail
    return VERDICT_CONTENT, detail


def verify_recovered(
    ledger: OracleLedger, fetch: Callable[[str, str, str], tuple[int, Any]], cycle: int
) -> dict[str, Any]:
    """Read back every key the oracle knows; adopt/clear uncertain writes; collect violations."""
    acked, pending = ledger.snapshot()
    counts: dict[str, int] = {}
    violations: list[dict[str, Any]] = []
    live: dict[str, tuple[str, int]] = {}
    for key in sorted(set(acked) | set(pending)):
        kind, ns, name = split_key(key)
        status, obj = fetch(kind, ns, name)
        a, p = acked.get(key), pending.get(key)
        verdict, detail = classify_key(kind, a, p, status, obj)
        counts[verdict] = counts.get(verdict, 0) + 1
        if verdict in VIOLATIONS:
            violations.append({"key": key, "verdict": verdict, "cycle": cycle, **detail})
            continue
        if verdict == VERDICT_ADOPTED and p is not None:
            ledger.record_ack(key, Ack(kind, ns, name, detail["uid"], detail["rv"], detail["digest"], p.gen, cycle, "read"))
        elif p is not None:
            ledger.record_clear(key, verdict)
        if verdict in (VERDICT_OK, VERDICT_ADOPTED):
            live[key] = (detail["uid"], detail["rv"])
    return {"checked": len(set(acked) | set(pending)), "verdicts": counts, "violations": violations, "live": live}


def midfile_verdict(outcome: str, violations: list[dict[str, Any]]) -> tuple[str, bool]:
    """Fail-closed outcome for mid-file corruption: (verdict, passed)."""
    if outcome == "refused":
        return "refused-startup", True
    if outcome != "ready":
        return f"not-ready-{outcome}", False
    kinds = {v["verdict"] for v in violations}
    if kinds & {VERDICT_CONTENT, VERDICT_UID, VERDICT_STATUS}:
        return "served-corrupt", False
    if kinds:
        return "silent-loss", False
    return "recovered-intact", True


# ---------------------------------------------------------------------------
# Filesystem / process safety
# ---------------------------------------------------------------------------


def _unescape_mount(path: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def filesystem_type(path: pathlib.Path, mountinfo: str | None = None) -> str:
    """fstype of the mount containing `path` (longest mount-point prefix in mountinfo)."""
    if mountinfo is None:
        mountinfo = pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    target = os.path.realpath(path)
    best, best_type = "", "unknown"
    for line in mountinfo.splitlines():
        pre, sep, post = line.partition(" - ")
        fields = pre.split()
        if not sep or len(fields) < 5 or not post.split():
            continue
        mnt = _unescape_mount(fields[4])
        inside = target == mnt or target.startswith(mnt.rstrip("/") + "/")
        if inside and len(mnt) >= len(best):
            best, best_type = mnt, post.split()[0]
    return best_type


def refuse_volatile(path: pathlib.Path, fs_type_of: Callable[[pathlib.Path], str]) -> str:
    fstype = fs_type_of(path)
    if fstype in VOLATILE_FSTYPES:
        raise SafetyError(
            f"refusing --work-dir {path} on volatile filesystem {fstype!r}: power-loss qualification "
            "needs a durable WAL (and --allow-volatile-wal is never passed)"
        )
    return fstype


def wal_lock_free(wal_dir: pathlib.Path) -> bool:
    """True iff nobody holds the rk-wal directory `flock` (probe-and-release)."""
    if not wal_dir.is_dir():
        return True
    fd = os.open(wal_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


def processes_holding(root: pathlib.Path) -> list[int]:
    """PIDs (readable by us) with an open fd or cwd beneath `root`."""
    prefix = os.path.realpath(root).rstrip("/") + "/"
    me = os.getpid()
    out: list[int] = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == me:
            continue
        base = f"/proc/{entry}"
        try:
            links = [os.readlink(f"{base}/cwd")]
            links += [os.readlink(f"{base}/fd/{fd}") for fd in os.listdir(f"{base}/fd")]
        except OSError:
            continue
        if any((ln + "/").startswith(prefix) for ln in links):
            out.append(int(entry))
    return sorted(out)


def session_members(sid: int) -> list[int]:
    out = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = pathlib.Path(f"/proc/{entry}/stat").read_text()
        except OSError:
            continue
        fields = stat.rsplit(")", 1)[-1].split()
        # fields[0] is state; session id is field 6 of /proc/pid/stat => index 3 here.
        if len(fields) > 3 and fields[3] == str(sid) and fields[0] != "Z":
            out.append(int(entry))
    return sorted(out)


def _pid_gone(pid: int) -> bool:
    try:
        stat = pathlib.Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return True
    return stat.rsplit(")", 1)[-1].split()[:1] == ["Z"]


def kill_pids(pids: list[int], wait: float = 5.0) -> None:
    """SIGKILL `pids` and wait (bounded) until each is gone or a zombie."""
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline and not all(_pid_gone(p) for p in pids):
        time.sleep(0.02)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def build_server_argv(
    binary: pathlib.Path, data_dir: pathlib.Path, port: int, extra: list[str]
) -> list[str]:
    for arg in extra:
        if arg.split("=", 1)[0] in FORBIDDEN_SERVER_FLAGS:
            raise SafetyError(f"refusing server flag {arg!r}: power-loss qualification requires a durable WAL")
        if arg.split("=", 1)[0] in ("--data-dir", "--bind-addr", "--kubeconfig", "--wal-fdatasync"):
            raise SafetyError(f"server flag {arg!r} is owned by the harness")
    argv = [
        str(binary),
        "server",
        "--single-node",
        "--data-dir",
        str(data_dir),
        "--bind-addr",
        f"127.0.0.1:{port}",
        "--wal-fdatasync",
        "--fake-runtime",
        "--no-proxy",
        "--no-metrics",
        *extra,
    ]
    if any(a.split("=", 1)[0] in FORBIDDEN_SERVER_FLAGS for a in argv) or "--wal-fdatasync" not in argv:
        raise SafetyError("internal: server argv lost its durable-WAL guarantee")
    return argv


# ---------------------------------------------------------------------------
# mTLS API client (stdlib only; credentials parsed from admin.kubeconfig)
# ---------------------------------------------------------------------------


class KubeClient:
    def __init__(self, kubeconfig: pathlib.Path, tls_dir: pathlib.Path) -> None:
        text = kubeconfig.read_text(encoding="utf-8")
        m = re.search(r'server:\s*["\']?(https://[^\s"\']+)["\']?', text)
        if m is None:
            raise VerificationError(f"no https server URL in {kubeconfig}")
        host_port = m.group(1).removeprefix("https://").rstrip("/")
        if host_port.startswith("["):
            host, port_s = host_port[1:].rsplit("]:", 1)
        else:
            host, port_s = host_port.rsplit(":", 1)
        self.host, self.port = host, int(port_s)
        tls_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        files: dict[str, pathlib.Path] = {}
        for key, fname in (
            ("certificate-authority-data", "ca.crt"),
            ("client-certificate-data", "client.crt"),
            ("client-key-data", "client.key"),
        ):
            mm = re.search(rf'{key}:\s*["\']?([A-Za-z0-9+/=]+)["\']?', text)
            if mm is None:
                raise VerificationError(f"missing {key} in {kubeconfig}")
            out = tls_dir / fname
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(base64.b64decode(mm.group(1)))
            files[key] = out
        self.ctx = ssl.create_default_context(cafile=str(files["certificate-authority-data"]))
        self.ctx.load_cert_chain(str(files["client-certificate-data"]), str(files["client-key-data"]))

    def connect(self, timeout: float) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=timeout)

    def request(self, method: str, path: str, body: Any = None, timeout: float = 15.0) -> tuple[int, Any]:
        conn = self.connect(timeout)
        try:
            headers = {"Accept": "application/json"}
            payload = None
            if body is not None:
                payload = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        if not raw:
            return status, None
        try:
            return status, json.loads(raw)
        except ValueError:
            return status, raw.decode(errors="replace")

    def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
        return self.request("GET", path, timeout=timeout)


class WatchStream:
    """Background reader of one `?watch=1` stream into a queue of decoded events."""

    def __init__(self, kube: KubeClient, path: str, timeout: float) -> None:
        self.events: "queue.Queue[dict[str, Any] | None]" = queue.Queue()
        self.conn = kube.connect(timeout)
        self.conn.request("GET", path, headers={"Accept": "application/json"})
        self.resp = self.conn.getresponse()
        self.status = self.resp.status
        self.thread: threading.Thread | None = None
        if self.status == 200:
            self.thread = threading.Thread(target=self._pump, daemon=True)
            self.thread.start()
        else:
            self.body = self.resp.read()[:500]

    def _pump(self) -> None:
        try:
            while True:
                line = self.resp.readline()
                if not line:
                    break
                if line.strip():
                    self.events.put(json.loads(line))
        except Exception:  # noqa: BLE001 - stream torn down by close() or timeout
            pass
        finally:
            self.events.put(None)

    def next_event(self, timeout: float) -> dict[str, Any] | None:
        try:
            return self.events.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self) -> None:
        sock = self.conn.sock
        try:
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)  # unblocks the reader without an SSL close race
        except OSError:
            pass
        if self.thread is not None:
            self.thread.join(timeout=5)
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# Server process lifecycle
# ---------------------------------------------------------------------------


class ServerProcess:
    """One `rustkube-server-single` incarnation-series on a fixed data dir and port."""

    def __init__(self, binary: pathlib.Path, data_dir: pathlib.Path, run_dir: pathlib.Path, label: str, extra: list[str]) -> None:
        self.binary = binary
        self.data_dir = data_dir
        self.run_dir = run_dir
        self.label = label
        self.port = pick_free_port()
        self.argv = build_server_argv(binary, data_dir, self.port, extra)
        self.proc: subprocess.Popen[bytes] | None = None
        self.starts = 0
        self.log_path = run_dir / f"{label}-server.log"
        self._log_fh: Any = None
        self.identity: dict[str, Any] | None = None
        self.last_ready_error = ""

    @property
    def wal_dir(self) -> pathlib.Path:
        return self.data_dir / "store" / "wal"

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self) -> None:
        if self.alive():
            raise VerificationError(f"{self.label}: server already running")
        if not wal_lock_free(self.wal_dir):
            raise VerificationError(f"{self.label}: WAL lock held before start (orphaned lock)")
        self._close_log()
        self._log_fh = open(self.log_path, "wb")
        self.starts += 1
        self.proc = subprocess.Popen(
            self.argv, stdin=subprocess.DEVNULL, stdout=self._log_fh, stderr=subprocess.STDOUT, start_new_session=True
        )

    def log_tail(self) -> str:
        try:
            data = self.log_path.read_bytes()
        except OSError:
            return ""
        return data[-LOG_TAIL_BYTES:].decode(errors="replace")

    def wait_ready(self, timeout: float) -> tuple[str, KubeClient | None]:
        """Returns ("ready", client), ("refused", None) on exit, or ("timeout", None)."""
        kc = self.data_dir / "admin.kubeconfig"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc is None or self.proc.poll() is not None:
                return "refused", None
            if kc.is_file() and kc.stat().st_size > 0:
                try:
                    kube = KubeClient(kc, self.run_dir / f"{self.label}-tls")
                    if kube.get("/readyz", timeout=3.0)[0] == 200:
                        st, version = kube.get("/version", timeout=5.0)
                        if st != 200:
                            raise SafetyError(f"/version returned HTTP {st}")
                        self.identity = verify_server_identity(version)
                        return "ready", kube
                except (OSError, http.client.HTTPException, ssl.SSLError, ValueError, VerificationError) as e:
                    self.last_ready_error = f"{type(e).__name__}: {e}"
            time.sleep(0.1)
        return "timeout", None

    def require_ready(self, timeout: float) -> KubeClient:
        outcome, kube = self.wait_ready(timeout)
        if kube is None:
            rc = self.proc.returncode if self.proc else None
            raise VerificationError(
                f"{self.label}: server not ready ({outcome}, rc={rc}, last error: {self.last_ready_error}):\n{self.log_tail()}"
            )
        return kube

    def sigkill(self) -> int:
        if self.proc is None:
            raise VerificationError(f"{self.label}: no server to kill")
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        rc = self.proc.wait(timeout=60)
        self._close_log()
        return rc

    def sigterm(self, timeout: float) -> int | None:
        if self.proc is None:
            return None
        self.proc.send_signal(signal.SIGTERM)
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.cleanup()
            return None
        self._close_log()
        return rc

    def post_exit_checks(self) -> dict[str, Any]:
        sid = self.proc.pid if self.proc else -1
        session = session_members(sid) if sid > 0 else []
        holders = processes_holding(self.data_dir)
        return {
            "wal_lock_free": wal_lock_free(self.wal_dir),
            "orphan_pids": sorted(set(session) | set(holders)),
        }

    def _close_log(self) -> None:
        if self._log_fh is not None:
            self._log_fh.close()
            self._log_fh = None

    def cleanup(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                pass
        if self.proc is not None:
            kill_pids(session_members(self.proc.pid))
        self._close_log()


# ---------------------------------------------------------------------------
# Concurrent write load
# ---------------------------------------------------------------------------

TRANSPORT_ERRORS = (OSError, http.client.HTTPException, ssl.SSLError, ValueError)


class WriteLoad:
    """Writers, one per (kind, index), each owning disjoint keys; every write goes through the ledger."""

    def __init__(
        self,
        kube: KubeClient,
        ledger: OracleLedger,
        ns: str,
        kinds: tuple[str, ...],
        writers_per_kind: int,
        keys_per_writer: int,
        seed: int,
        cycle: int,
        live: dict[str, tuple[str, int]],
    ) -> None:
        self.kube, self.ledger, self.ns, self.cycle = kube, ledger, ns, cycle
        self.live = dict(live)
        self._live_lock = threading.Lock()
        self._stop = threading.Event()
        self._count_lock = threading.Lock()
        self.acks = 0
        self.inflight = 0
        self.errors = 0
        self.conflicts = 0
        self.violations: list[dict[str, Any]] = []
        self.threads: list[threading.Thread] = []
        for kind in kinds:
            for w in range(writers_per_kind):
                names = [f"{kind.lower()}-w{w}-k{k}" for k in range(keys_per_writer)]
                rng = random.Random(f"{seed}:{cycle}:{kind}:{w}")
                self.threads.append(threading.Thread(target=self._run, args=(kind, names, rng), daemon=True))

    def start(self) -> None:
        for t in self.threads:
            t.start()

    def stop(self) -> None:
        self._stop.set()
        for t in self.threads:
            t.join(timeout=60)

    def _bump(self, attr: str, delta: int = 1) -> None:
        with self._count_lock:
            setattr(self, attr, getattr(self, attr) + delta)

    def _run(self, kind: str, names: list[str], rng: random.Random) -> None:
        i = 0
        while not self._stop.is_set():
            name = names[i % len(names)]
            i += 1
            try:
                self.write_once(kind, name, rng)
            except TRANSPORT_ERRORS:
                self._bump("errors")
                self._stop.wait(0.02)
            except Exception as e:  # noqa: BLE001 - surfaced as a violation, never swallowed
                key = object_key(kind, self.ns, name)
                self.violations.append({"key": key, "verdict": "writer-exception", "cycle": self.cycle, "error": repr(e)[:300]})
                return

    def _resync(self, kind: str, name: str) -> bool:
        """Resolve an uncertain write by reading back; returns True when the key is writable."""
        key = object_key(kind, self.ns, name)
        acked, pending = self.ledger.snapshot()
        status, obj = self.kube.get(object_path(kind, self.ns, name), timeout=10.0)
        verdict, detail = classify_key(kind, acked.get(key), pending.get(key), status, obj)
        if verdict in VIOLATIONS:
            self.violations.append({"key": key, "verdict": verdict, "cycle": self.cycle, "phase": "live-resync", **detail})
            return False
        p = pending.get(key)
        if verdict == VERDICT_ADOPTED and p is not None:
            self.ledger.record_ack(key, Ack(kind, self.ns, name, detail["uid"], detail["rv"], detail["digest"], p.gen, self.cycle, "read"))
        elif p is not None:
            self.ledger.record_clear(key, verdict)
        with self._live_lock:
            if verdict == VERDICT_NOT_APPLIED:
                self.live.pop(key, None)
            else:
                self.live[key] = (detail["uid"], detail["rv"])
        return True

    def write_once(self, kind: str, name: str, rng: random.Random) -> None:
        key = object_key(kind, self.ns, name)
        _, pending = self.ledger.snapshot()
        if key in pending and not self._resync(kind, name):
            return
        with self._live_lock:
            cur = self.live.get(key)
        gen = self.ledger.next_gen(key)
        body = build_object(kind, self.ns, name, gen, rng)
        digest = content_digest(kind, body)
        if cur is None:
            method, path, base_rv = "POST", collection_path(kind, self.ns), 0
        else:
            method, path, base_rv = "PUT", object_path(kind, self.ns, name), cur[1]
            body["metadata"]["uid"] = cur[0]
            body["metadata"]["resourceVersion"] = str(cur[1])
        self.ledger.record_intent(key, method, digest, gen, base_rv, self.cycle)
        self._bump("inflight")
        try:
            status, obj = self.kube.request(method, path, body, timeout=15.0)
        finally:
            self._bump("inflight", -1)
        if status in (200, 201) and isinstance(obj, dict):
            meta = obj.get("metadata") or {}
            got = content_digest(kind, obj)
            if got != digest:
                self.violations.append({"key": key, "verdict": "ack-content-mismatch", "cycle": self.cycle})
            ack = Ack(kind, self.ns, name, str(meta.get("uid")), parse_rv(meta.get("resourceVersion")), got, gen, self.cycle)
            self.ledger.record_ack(key, ack)
            with self._live_lock:
                self.live[key] = (ack.uid, ack.rv)
            self._bump("acks")
        elif status == 409:
            self._bump("conflicts")
            self._resync(kind, name)
        elif 400 <= status < 500 and status != 429:
            self.ledger.record_clear(key, f"rejected-{status}")
            self.violations.append({"key": key, "verdict": "unexpected-reject", "status": status, "cycle": self.cycle, "body": str(obj)[:300]})
            self._stop.wait(0.2)
        else:
            self._bump("errors")


def ensure_namespace(kube: KubeClient, ns: str, attempts: int = 4) -> None:
    """Create `ns` (idempotent: 409 AlreadyExists is fine; transport errors are retried)."""
    body: Any = None
    for i in range(attempts):
        try:
            st, body = kube.request("POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}})
        except TRANSPORT_ERRORS as e:
            st, body = -1, repr(e)
            time.sleep(0.5 * (i + 1))
            continue
        if st in (200, 201, 409):
            return
        if st < 500 and st != 429:
            break
    raise VerificationError(f"namespace {ns} create failed (HTTP {st}): {body}")


def list_rv(kube: KubeClient, ns: str) -> int:
    st, body = kube.get(f"{collection_path('ConfigMap', ns)}?limit=1")
    if st != 200 or not isinstance(body, dict):
        raise VerificationError(f"list ConfigMaps failed (HTTP {st})")
    return parse_rv((body.get("metadata") or {}).get("resourceVersion"))


def make_fetch(kube: KubeClient) -> Callable[[str, str, str], tuple[int, Any]]:
    def fetch(kind: str, ns: str, name: str) -> tuple[int, Any]:
        last: Exception | None = None
        for _ in range(5):
            try:
                return kube.get(object_path(kind, ns, name), timeout=10.0)
            except TRANSPORT_ERRORS as e:
                last = e
                time.sleep(0.2)
        raise VerificationError(f"GET {kind}/{ns}/{name} failed: {last}")

    return fetch


def write_sequential(kube: KubeClient, ledger: OracleLedger, ns: str, count: int, seed: int, cycle: int, live: dict[str, tuple[str, int]]) -> dict[str, tuple[str, int]]:
    """`count` acknowledged writes, round-robin over kinds; returns the live (uid, rv) map."""
    load = WriteLoad(kube, ledger, ns, (), 1, 1, seed, cycle, live)
    rng = random.Random(f"{seed}:{cycle}:sequential")
    kinds = tuple(KINDS)
    i = 0
    while load.acks < count:
        if i > count * 5:
            raise VerificationError(f"sequential writes made no progress ({load.acks}/{count} acked)")
        kind = kinds[i % len(kinds)]
        load.write_once(kind, f"{kind.lower()}-seq-{(i // len(kinds)) % 3}", rng)
        i += 1
    if load.violations:
        raise VerificationError(f"violations during sequential writes: {load.violations[:5]}")
    return load.live


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Ctx:
    args: argparse.Namespace
    binary: pathlib.Path
    run_dir: pathlib.Path
    servers: list[ServerProcess]
    report: dict[str, Any]
    ledgers: list[OracleLedger] = dataclasses.field(default_factory=list)
    kill_state: dict[str, Any] | None = None

    def ledger(self, label: str) -> OracleLedger:
        led = OracleLedger(self.run_dir / f"{label}-ledger.jsonl")
        self.ledgers.append(led)
        return led

    def server(self, label: str, data_dir: pathlib.Path) -> ServerProcess:
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        s = ServerProcess(self.binary, data_dir, self.run_dir, label, list(self.args.server_arg))
        self.servers.append(s)
        return s


def _check_post_exit(label: str, s: ServerProcess, failures: list[str]) -> dict[str, Any]:
    post = s.post_exit_checks()
    if not post["wal_lock_free"]:
        failures.append(f"{label}: WAL directory flock still held after exit (orphaned lock)")
    if post["orphan_pids"]:
        failures.append(f"{label}: orphan processes after exit: {post['orphan_pids']}")
        kill_pids(post["orphan_pids"])
    return post


def _verify_restart(label: str, kube: KubeClient, ledger: OracleLedger, ns: str, cycle: int, rv_floor: int, failures: list[str]) -> dict[str, Any]:
    res = verify_recovered(ledger, make_fetch(kube), cycle)
    lrv = list_rv(kube, ns)
    if lrv < rv_floor:
        failures.append(f"{label}: server list RV regressed after restart ({lrv} < {rv_floor})")
    for v in res["violations"]:
        failures.append(f"{label}: cycle {cycle}: {v['verdict']} {v['key']}")
    lost = sum(1 for v in res["violations"] if v["verdict"] == VERDICT_LOST)
    return {"verify": {k: v for k, v in res.items() if k != "live"}, "list_rv": lrv, "live": res["live"], "lost": lost}


def scenario_kill(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    data_dir = ctx.run_dir / "kill-data"
    s = ctx.server("kill", data_dir)
    ledger = ctx.ledger("kill")
    failures: list[str] = []
    cycles: list[dict[str, Any]] = []
    live: dict[str, tuple[str, int]] = {}
    rv_floor = 0
    lost = 0
    for cycle in range(a.kill_cycles):
        s.start()
        kube = s.require_ready(a.ready_timeout)
        rec: dict[str, Any] = {"cycle": cycle}
        if cycle == 0:
            ensure_namespace(kube, a.namespace)
        else:
            v = _verify_restart("kill", kube, ledger, a.namespace, cycle, rv_floor, failures)
            live = v.pop("live")
            lost += v["lost"]
            rec.update(v)
            rv_floor = max(rv_floor, v["list_rv"])
        load = WriteLoad(kube, ledger, a.namespace, tuple(KINDS), a.writers_per_kind, a.keys_per_writer, a.seed, cycle, live)
        load.start()
        deadline = time.monotonic() + a.cycle_ack_timeout
        while load.acks < a.min_acks_per_cycle and time.monotonic() < deadline and s.alive():
            time.sleep(0.02)
        if load.acks < a.min_acks_per_cycle:
            load.stop()
            raise VerificationError(f"kill cycle {cycle}: only {load.acks} acks before timeout\n{s.log_tail()}")
        time.sleep(random.Random(f"{a.seed}:dwell:{cycle}").uniform(a.dwell_min, a.dwell_max))
        inflight = load.inflight
        ledger.record_event("kill", cycle=cycle, inflight=inflight)
        rc = s.sigkill()
        load.stop()
        live = load.live
        rv_floor = max(rv_floor, ledger.max_acked_rv)
        post = _check_post_exit(f"kill cycle {cycle}", s, failures)
        if rc != -signal.SIGKILL:
            failures.append(f"kill cycle {cycle}: server exit status {rc}, expected -SIGKILL")
        for viol in load.violations:
            failures.append(f"kill cycle {cycle}: live {viol['verdict']} {viol['key']}")
        rec.update(
            acks=load.acks, inflight_at_kill=inflight, conflicts=load.conflicts, transport_errors=load.errors,
            exit_status=rc, **post,
        )
        cycles.append(rec)
        log(f"kill cycle {cycle + 1}/{a.kill_cycles}: {load.acks} acks, {inflight} in flight at SIGKILL")
    s.start()
    kube = s.require_ready(a.ready_timeout)
    final = _verify_restart("kill", kube, ledger, a.namespace, a.kill_cycles, rv_floor, failures)
    live = final.pop("live")
    lost += final["lost"]
    rv_floor = max(rv_floor, final["list_rv"])
    ctx.kill_state = {"server": s, "kube": kube, "ledger": ledger, "rv_floor": rv_floor, "live": live}
    for r in ledger.ack_rv_regressions:
        failures.append(f"kill: server acknowledged {r['key']} at rv {r['rv']} below its earlier ack rv {r['previous_rv']}")
    acked, pending = ledger.snapshot()
    return {
        "passed": not failures,
        "failures": failures,
        "lost_acknowledged_writes": lost,
        "recovery_verified": True,
        "kill_cycles": len(cycles),
        "total_acks": ledger.total_acks,
        "acked_keys": len(acked),
        "unresolved_pending": len(pending),
        "max_acked_rv": ledger.max_acked_rv,
        "cycles_with_inflight_at_kill": sum(1 for c in cycles if c["inflight_at_kill"] > 0),
        "final_recovery": final,
        "cycles": cycles,
        "ack_rv_regressions": ledger.ack_rv_regressions,
    }


def _collect_events(w: WatchStream, until: Callable[[list[dict[str, Any]]], bool], timeout: float) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not until(events):
        ev = w.next_event(max(0.05, deadline - time.monotonic()))
        if ev is None:
            break
        events.append(ev)
    return events


def check_watch_sequence(events: list[dict[str, Any]], start_rv: int, name: str, expected: list[tuple[str, int, str]]) -> list[str]:
    """Probe events must match `expected` (type, rv or 0 for any, uid) with strictly increasing RVs > start_rv."""
    errs: list[str] = []
    last = start_rv
    probe: list[dict[str, Any]] = []
    for ev in events:
        if ev.get("type") == "BOOKMARK":
            continue
        if ev.get("type") == "ERROR":
            errs.append(f"watch ERROR event: {str(ev.get('object'))[:200]}")
            continue
        meta = (ev.get("object") or {}).get("metadata") or {}
        rv = parse_rv(meta.get("resourceVersion"))
        if rv <= last:
            errs.append(f"watch event {ev.get('type')} rv={rv} not > {last}")
        last = max(last, rv)
        if meta.get("name") == name:
            probe.append(ev)
    got = [(ev["type"], parse_rv(ev["object"]["metadata"]["resourceVersion"]), ev["object"]["metadata"].get("uid")) for ev in probe]
    if len(got) != len(expected):
        errs.append(f"watch probe events {[g[0] for g in got]} != {[e[0] for e in expected]}")
        return errs
    for (gt, grv, guid), (et, erv, euid) in zip(got, expected):
        if gt != et or guid != euid or (erv and grv != erv):
            errs.append(f"watch event mismatch: got {(gt, grv, guid)} expected {(et, erv, euid)}")
    return errs


def scenario_watch(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    failures: list[str] = []
    st = ctx.kill_state
    if st is None:
        s = ctx.server("watch", ctx.run_dir / "watch-data")
        s.start()
        kube = s.require_ready(a.ready_timeout)
        ensure_namespace(kube, a.namespace)
        precrash_rv = 0
    else:
        s, kube, precrash_rv = st["server"], st["kube"], st["rv_floor"]
    ns = a.namespace
    rv0 = list_rv(kube, ns)
    path = f"{collection_path('ConfigMap', ns)}?watch=1&resourceVersion={rv0}&timeoutSeconds=30"
    w = WatchStream(kube, path, timeout=30)
    if w.status != 200:
        raise VerificationError(f"watch from rv {rv0} failed: HTTP {w.status}")
    name = "watch-probe"
    try:
        cm = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": ns}, "data": {"v": "1"}}
        s1, c1 = kube.request("POST", collection_path("ConfigMap", ns), cm)
        if s1 != 201:
            raise VerificationError(f"watch probe create HTTP {s1}: {c1}")
        uid, rv1 = c1["metadata"]["uid"], parse_rv(c1["metadata"]["resourceVersion"])
        c1["data"] = {"v": "2"}
        s2, c2 = kube.request("PUT", object_path("ConfigMap", ns, name), c1)
        if s2 != 200:
            raise VerificationError(f"watch probe update HTTP {s2}: {c2}")
        rv2 = parse_rv(c2["metadata"]["resourceVersion"])
        s3, _ = kube.request("DELETE", object_path("ConfigMap", ns, name))
        if s3 not in (200, 202):
            raise VerificationError(f"watch probe delete HTTP {s3}")
        events = _collect_events(
            w, lambda evs: any(e.get("type") == "DELETED" and e["object"]["metadata"].get("name") == name for e in evs), 15.0
        )
    finally:
        w.close()
    failures += check_watch_sequence(events, rv0, name, [("ADDED", rv1, uid), ("MODIFIED", rv2, uid), ("DELETED", 0, uid)])
    if (s3_get := kube.get(object_path("ConfigMap", ns, name))[0]) != 404:
        failures.append(f"deleted watch probe still readable (HTTP {s3_get})")

    resume: dict[str, Any] = {"from_rv": precrash_rv}
    if precrash_rv > 0:
        wr = WatchStream(kube, f"{collection_path('ConfigMap', ns)}?watch=1&resourceVersion={precrash_rv}&timeoutSeconds=2", timeout=10)
        try:
            if wr.status == 410:
                resume["outcome"] = "http-410"
            elif wr.status != 200:
                failures.append(f"watch resume from pre-crash rv {precrash_rv}: HTTP {wr.status}")
            else:
                evs = _collect_events(wr, lambda _e: False, 4.0)
                errs = [e for e in evs if e.get("type") == "ERROR"]
                if errs and (errs[0].get("object") or {}).get("code") == 410:
                    resume["outcome"] = "expired-410"
                else:
                    stale = [e for e in evs if e.get("type") != "ERROR" and parse_rv(e["object"]["metadata"]["resourceVersion"]) <= precrash_rv]
                    if stale or errs:
                        failures.append(f"watch resume replayed {len(stale)} events at/below rv {precrash_rv} or errored: {errs[:1]}")
                    resume["outcome"] = "streamed"
                    resume["events"] = len(evs)
        finally:
            wr.close()

    crud_name = "crud-probe"
    sec = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": crud_name, "namespace": ns}, "type": "Opaque", "data": {"k": "djE="}}
    sp = object_path("Secret", ns, crud_name)
    c_post, o = kube.request("POST", collection_path("Secret", ns), sec)
    c_get, g = kube.get(sp)
    crud_ok = c_post == 201 and c_get == 200 and (g or {}).get("data") == {"k": "djE="}
    if crud_ok:
        o["data"] = {"k": "djI="}
        c_put, _ = kube.request("PUT", sp, o)
        c_get2, g2 = kube.get(sp)
        c_del, _ = kube.request("DELETE", sp)
        c_gone, _ = kube.get(sp)
        crud_ok = c_put == 200 and c_get2 == 200 and (g2 or {}).get("data") == {"k": "djI="} and c_del in (200, 202) and c_gone == 404
    if not crud_ok:
        failures.append("fresh Secret CRUD after recovery failed")

    rc = s.sigterm(a.shutdown_timeout)
    if rc != 0:
        failures.append(f"SIGTERM shutdown exit status {rc}, expected 0")
    post = _check_post_exit("watch shutdown", s, failures)
    return {
        "passed": not failures,
        "failures": failures,
        "watch_from_rv": rv0,
        "watch_events": len(events),
        "resume": resume,
        "crud_ok": crud_ok,
        "sigterm_exit_status": rc,
        **post,
    }


def scenario_torn_tail(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    failures: list[str] = []
    s = ctx.server("torn-tail", ctx.run_dir / "torn-tail-data")
    ledger = ctx.ledger("torn-tail")
    s.start()
    kube = s.require_ready(a.ready_timeout)
    ensure_namespace(kube, a.namespace)
    live = write_sequential(kube, ledger, a.namespace, a.sequential_writes, a.seed, 0, {})
    ledger.record_event("kill", cycle=0, inflight=0)
    rc = s.sigkill()
    if rc != -signal.SIGKILL:
        failures.append(f"torn-tail: exit status {rc}, expected -SIGKILL")
    _check_post_exit("torn-tail pre-injection", s, failures)
    before = wal_summary(s.wal_dir)
    inj = inject_torn_tail(s.wal_dir)
    log(f"torn-tail: injected {inj['written_bytes']}/{inj['frame_len']} bytes at {inj['segment']}@{inj['offset']}")
    s.start()
    outcome, kube2 = s.wait_ready(a.ready_timeout)
    result: dict[str, Any] = {"wal_before": before, "injection": inj, "restart": outcome, "recovery_verified": False, "lost_acknowledged_writes": 0}
    if kube2 is None:
        failures.append(f"torn-tail: server did not recover from a torn trailing frame ({outcome}):\n{s.log_tail()}")
        s.cleanup()
    else:
        v = _verify_restart("torn-tail", kube2, ledger, a.namespace, 1, ledger.max_acked_rv, failures)
        live = v.pop("live")
        result["recovery_verified"] = True
        result["lost_acknowledged_writes"] = v.pop("lost")
        result["recovery"] = v
        write_sequential(kube2, ledger, a.namespace, max(4, a.sequential_writes // 4), a.seed, 1, live)
        result["post_recovery_acks"] = ledger.total_acks
        rc2 = s.sigterm(a.shutdown_timeout)
        if rc2 != 0:
            failures.append(f"torn-tail: SIGTERM exit status {rc2}, expected 0")
        result["sigterm_exit_status"] = rc2
    result.update(_check_post_exit("torn-tail final", s, failures))
    return {"passed": not failures, "failures": failures, "acked_keys": len(ledger.acked), **result}


def scenario_midfile(ctx: Ctx) -> dict[str, Any]:
    a = ctx.args
    failures: list[str] = []
    s = ctx.server("midfile", ctx.run_dir / "midfile-data")
    ledger = ctx.ledger("midfile")
    s.start()
    kube = s.require_ready(a.ready_timeout)
    ensure_namespace(kube, a.namespace)
    write_sequential(kube, ledger, a.namespace, a.sequential_writes, a.seed, 0, {})
    s.sigkill()
    _check_post_exit("midfile batch A", s, failures)
    s.start()
    kube = s.require_ready(a.ready_timeout)
    v = _verify_restart("midfile pre-injection", kube, ledger, a.namespace, 1, ledger.max_acked_rv, failures)
    write_sequential(kube, ledger, a.namespace, a.sequential_writes, a.seed, 1, v["live"])
    s.sigkill()
    _check_post_exit("midfile batch B", s, failures)
    inj = inject_midfile_corruption(s.wal_dir, a.midfile_target)
    log(f"midfile: flipped byte {inj['segment']}@{inj['byte_offset']} ({inj['target']})")
    s.start()
    outcome, kube2 = s.wait_ready(a.midfile_ready_timeout)
    result: dict[str, Any] = {"injection": inj, "restart": outcome}
    violations: list[dict[str, Any]] = []
    if kube2 is not None:
        res = verify_recovered(ledger, make_fetch(kube2), 2)
        violations = res["violations"]
        result["recovery"] = {k: v for k, v in res.items() if k != "live"}
        s.sigterm(a.shutdown_timeout)
    elif outcome == "refused":
        result["exit_status"] = s.proc.returncode if s.proc else None
        if result["exit_status"] == 0:
            outcome = "exit-0"
        result["log_tail"] = s.log_tail()[-600:]
        seg = s.wal_dir / inj["segment"]
        untouched = file_sha256(seg) == inj["segment_sha256_after_injection"]
        result["disk_untouched"] = untouched
        if not untouched:
            failures.append("midfile: refused start-up but modified the corrupted segment")
    else:
        s.cleanup()
    verdict, ok = midfile_verdict(outcome, violations)
    result["verdict"] = verdict
    result["recovery_verified"] = outcome in ("ready", "refused")
    result["lost_acknowledged_writes"] = sum(1 for x in violations if x["verdict"] == VERDICT_LOST)
    if not ok:
        failures.append(f"midfile: {verdict} ({len(violations)} acknowledged-write violations)")
    result.update(_check_post_exit("midfile final", s, failures))
    return {"passed": not failures, "failures": failures, **result}


SCENARIO_FUNCS: dict[str, Callable[[Ctx], dict[str, Any]]] = {
    "kill": scenario_kill,
    "watch": scenario_watch,
    "torn-tail": scenario_torn_tail,
    "midfile": scenario_midfile,
}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

DESCRIPTION = "Phase-3 test-crash-powerloss: crash-kill and power-loss qualification of rustkube-server-single"


def parse_scenarios(value: str) -> list[str]:
    items = [x.strip() for x in value.split(",") if x.strip()]
    bad = [x for x in items if x not in SCENARIOS]
    if bad or not items:
        raise argparse.ArgumentTypeError(f"unknown scenarios {bad}; choose from {','.join(SCENARIOS)}")
    return [x for x in SCENARIOS if x in items]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=DESCRIPTION)
    p.add_argument("--bin-dir", required=True, type=pathlib.Path, help=f"directory holding the release {SERVER_BIN}")
    p.add_argument("--work-dir", required=True, type=pathlib.Path, help="durable (non-tmpfs) directory for run data")
    p.add_argument("--report-out", type=pathlib.Path, help="write the JSON report here")
    p.add_argument("--scenarios", type=parse_scenarios, default=list(SCENARIOS), help=f"comma list of {','.join(SCENARIOS)}")
    p.add_argument("--kill-cycles", type=int, default=10)
    p.add_argument("--writers-per-kind", type=int, default=2)
    p.add_argument("--keys-per-writer", type=int, default=4)
    p.add_argument("--min-acks-per-cycle", type=int, default=20)
    p.add_argument("--dwell-min", type=float, default=0.5, help="seconds of write load after min acks, before SIGKILL")
    p.add_argument("--dwell-max", type=float, default=2.0)
    p.add_argument("--sequential-writes", type=int, default=40)
    p.add_argument("--midfile-target", choices=("older-segment", "active-segment"), default="older-segment")
    p.add_argument("--ready-timeout", type=float, default=120.0)
    p.add_argument("--midfile-ready-timeout", type=float, default=60.0)
    p.add_argument("--cycle-ack-timeout", type=float, default=60.0)
    p.add_argument("--shutdown-timeout", type=float, default=60.0)
    p.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    p.add_argument("--seed", type=int, default=20261205)
    p.add_argument("--server-arg", action="append", default=[], help="extra server flag (repeatable, use --server-arg=--flag)")
    p.add_argument("--keep-run-dir", action="store_true", help="keep the run directory for forensics")
    p.add_argument("--allow-volatile-wal", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--ephemeral", action="store_true", help=argparse.SUPPRESS)
    return p


def validate_args(a: argparse.Namespace) -> None:
    if a.allow_volatile_wal or a.ephemeral:
        raise SafetyError("refusing --allow-volatile-wal/--ephemeral: power-loss qualification requires a durable WAL")
    for name in ("kill_cycles", "writers_per_kind", "keys_per_writer", "min_acks_per_cycle", "sequential_writes"):
        if getattr(a, name) < 1:
            raise SafetyError(f"--{name.replace('_', '-')} must be >= 1")
    if not 0 <= a.dwell_min <= a.dwell_max:
        raise SafetyError("--dwell-min must be within [0, --dwell-max]")
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", a.namespace):
        raise SafetyError(f"invalid --namespace {a.namespace!r}")
    build_server_argv(pathlib.Path(SERVER_BIN), pathlib.Path("/nonexistent"), 1, list(a.server_arg))


def resolve_binary(bin_dir: pathlib.Path) -> pathlib.Path:
    b = bin_dir / SERVER_BIN
    if not b.is_file() or not os.access(b, os.X_OK):
        raise SafetyError(f"{b} is not an executable file")
    return b.resolve()


def write_report(path: pathlib.Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True, default=str)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def exit_criteria(report: dict[str, Any]) -> dict[str, Any]:
    sc = report["scenarios"]
    injected = (sc.get("kill") or {}).get("kill_cycles", 0) + sum(1 for k in ("torn-tail", "midfile") if k in sc)
    durable = [k for k in sc if k != "watch"]
    lost = sum(int(sc[k].get("lost_acknowledged_writes", 0)) for k in durable)
    verified = all(sc[k].get("recovery_verified") for k in durable)
    return {
        "lost_acknowledged_writes": lost,
        "no_acknowledged_write_lost": bool(durable) and verified and lost == 0 and not report.get("error"),
        "injected_crashes": injected,
        "target_injected_crashes": TARGET_INJECTED_CRASHES,
        "target_met": injected >= TARGET_INJECTED_CRASHES,
        "not_covered_here": ["no leaked netns/IP/mount", "containers re-adopted"],
    }


def run(argv: list[str] | None = None, fs_type_of: Callable[[pathlib.Path], str] = filesystem_type) -> tuple[int, dict[str, Any]]:
    args = build_parser().parse_args(argv)
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "node": NODE_ID,
        "started_unix": int(time.time()),
        "scenarios": {},
        "passed": False,
    }
    servers: list[ServerProcess] = []
    run_dir: pathlib.Path | None = None
    ctx: Ctx | None = None
    code = EXIT_FAIL
    try:
        validate_args(args)
        binary = resolve_binary(args.bin_dir)
        work_dir = args.work_dir.resolve()
        if not work_dir.is_dir():
            raise SafetyError(f"--work-dir {work_dir} is not a directory")
        report["work_dir_fstype"] = refuse_volatile(work_dir, fs_type_of)
        report["binary"] = {"path": str(binary), "sha256": file_sha256(binary)}
        report["config"] = {
            k: getattr(args, k)
            for k in ("scenarios", "kill_cycles", "writers_per_kind", "keys_per_writer", "min_acks_per_cycle", "sequential_writes", "midfile_target", "seed", "server_arg")
        }
        run_dir = pathlib.Path(tempfile.mkdtemp(prefix=RUN_DIR_PREFIX, dir=work_dir))
        os.chmod(run_dir, 0o700)
        ctx = Ctx(args, binary, run_dir, servers, report)
        report["server_argv_template"] = build_server_argv(binary, pathlib.Path("<data-dir>"), 0, list(args.server_arg))
        for name in args.scenarios:
            log(f"scenario {name}: start")
            res = SCENARIO_FUNCS[name](ctx)
            report["scenarios"][name] = res
            log(f"scenario {name}: {'PASS' if res['passed'] else 'FAIL'}")
        report["passed"] = all(r["passed"] for r in report["scenarios"].values())
        code = EXIT_PASS if report["passed"] else EXIT_FAIL
    except SafetyError as e:
        report["error"] = f"refused: {e}"
        code = EXIT_REFUSED
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001 - every failure is reported, never hidden
        report["error"] = f"{type(e).__name__}: {e}"
        report["traceback"] = traceback.format_exc()[-3000:]
        code = EXIT_FAIL
    finally:
        report["server_identity"] = next((s.identity for s in servers if s.identity), None)
        for s in servers:
            s.cleanup()
        for led in ctx.ledgers if ctx is not None else ():
            led.close()
        if run_dir is not None:
            leftovers = processes_holding(run_dir)
            if leftovers:
                report.setdefault("cleanup", {})["killed_orphans"] = leftovers
                kill_pids(leftovers)
            if args.keep_run_dir:
                report["run_dir"] = str(run_dir)
            else:
                shutil.rmtree(run_dir, ignore_errors=True)
        report["finished_unix"] = int(time.time())
        report["exit_criteria"] = exit_criteria(report)
        if code != EXIT_PASS:
            report["passed"] = False
        if args.report_out:
            write_report(args.report_out, report)
    return code, report


def main(argv: list[str] | None = None) -> int:
    def on_term(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"signal {signum}")

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, on_term)
    code, report = run(argv)
    summary = {k: report.get(k) for k in ("node", "passed", "error", "exit_criteria")}
    summary["scenarios"] = {k: v.get("passed") for k, v in report["scenarios"].items()}
    print(json.dumps(summary, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
