#!/usr/bin/env python3
"""Repeatable release gate for `rustkube-server-ha` (3-voter HA control plane).

Spawns three real `rustkube-server-single server --ha-cluster --disable-agent`
processes sharing `ha-pki` cluster PKI + Raft peer mTLS and an `rk-crypto-kms`
key file, then drives pinned `kubectl v1.37.3` (from
`tools/kubectl-skew-harness/versions.json`) through:

  1. Shared cluster PKI + `/readyz` == 200 across all 3 voters and single Raft leader.
  2. Follower write forwarding: a write sent to a follower is forwarded to the
     Raft leader over the peer channel (`201`), is readable on that follower
     and the leader, and a duplicate create via the other follower is `409`.
  3. Leader CRUD (`ConfigMap`), encrypted `Secret` (`rk-crypto-kms`), CRD +
     Custom Resource (`with_crds()`), and zero local `Node` registration (`--disable-agent`).
  4. Linearizable follower reads via pinned `kubectl v1.37.3` on both followers.
  5. Encryption at rest, inspected for real: every voter's HA store dir MUST
     exist with readable WAL segments; zstd-compressed `RKHS` checkpoints are
     decoded (failing closed if they cannot be); ZERO plaintext Secret sentinel
     bytes in raw WAL segments or decoded checkpoints, and a POSITIVE KMS v2
     envelope (`k8s:enc:kms:v2:`) next to the Secret's storage key.
  6. Single active `kube-system/kube-controller-manager` and
     `kube-system/kube-scheduler` `Lease` holders, and `default/kubernetes`
     Endpoints + EndpointSlice publishing the leader's API endpoint.
  7. Leader `SIGKILL` failover (< 5.0s), zero lost committed objects, clean
     post-failover writes on the new leader, Lease takeover, and
     `default/kubernetes` Endpoints + EndpointSlice re-published for the
     SURVIVING leader with a successful HTTPS call to the published endpoint.
  8. Graceful SIGTERM teardown of every surviving voter BEFORE the verdict:
     a crash, non-zero exit, SIGTERM timeout, or SIGKILL escalation fails the
     gate (cleanup itself stays unconditional in `finally:`).

Every check uses explicit `check()` (never bare `assert`) so `--self-test` and
live runs behave identically under `PYTHONOPTIMIZE=2`. All child processes run
in isolated process groups and are torn down unconditionally in `finally:`.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import http.client
import json
import ipaddress
import lzma
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
sys.path.insert(0, str(SKEW_DIR))
from skewharness import install as skew_install  # noqa: E402

KUBECTL_SLOT = "1.37"
VOTER_IDS = (1, 2, 3)
FAILOVER_BUDGET_S = 5.0
SIGTERM_GRACE_S = 20.0
SECRET_NAME = "ha-gate-secret"
SECRET_STORAGE_KEY = f"/registry/secrets/default/{SECRET_NAME}".encode()
KMS_ENVELOPE_PREFIX = b"k8s:enc:kms:v2:"
ENVELOPE_WINDOW = 512
SNAPSHOT_MAGIC = b"RKHS"
ZSTD_FRAME_MAGIC = b"\x28\xb5\x2f\xfd"

WIDGET_CRD_YAML = """\
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.com
spec:
  group: example.com
  scope: Namespaced
  names:
    plural: widgets
    singular: widget
    kind: Widget
    shortNames: [wd]
  versions:
  - name: v1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        properties:
          spec:
            type: object
            properties:
              color:
                type: string
              size:
                type: integer
                default: 5
"""

WIDGET_CR_YAML = """\
apiVersion: example.com/v1
kind: Widget
metadata:
  name: alpha
  namespace: default
spec:
  color: indigo
"""

WIDGET_CR_AFTER_YAML = """\
apiVersion: example.com/v1
kind: Widget
metadata:
  name: beta
  namespace: default
spec:
  color: amber
"""


class GateError(RuntimeError):
    """Raised when any release-gate invariant fails."""


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def zstd_decompress(frame: bytes, *, exact: bool = False) -> bytes:
    """Decompresses ONE complete zstd frame, failing closed.

    With `exact=True` trailing bytes after the frame are an error (an `RKHS`
    payload is exactly `z_len` bytes of compressed checkpoint); otherwise they
    are ignored.
    """
    if _ZSTD_FORCE_CLI:
        return zstd_decompress_cli(frame, exact=exact)
    try:
        from compression import zstd as stdlib_zstd  # Python >= 3.14
    except ImportError:
        stdlib_zstd = None
    if stdlib_zstd is not None:
        dec = stdlib_zstd.ZstdDecompressor()
        try:
            out = dec.decompress(frame)
        except stdlib_zstd.ZstdError as e:
            raise GateError(f"zstd decode failed: {e}") from e
        check(dec.eof, "zstd frame is truncated")
        check(not exact or not dec.unused_data, "trailing bytes after the zstd frame")
        return out
    try:
        import zstandard  # type: ignore[import-not-found]
    except ImportError:
        zstandard = None
    if zstandard is not None:
        try:
            dobj = zstandard.ZstdDecompressor().decompressobj()
            out = dobj.decompress(frame)
        except zstandard.ZstdError as e:
            raise GateError(f"zstd decode failed: {e}") from e
        check(dobj.eof, "zstd frame is truncated")
        check(not exact or not dobj.unused_data, "trailing bytes after the zstd frame")
        return out
    return zstd_decompress_cli(frame, exact=exact)


def zstd_frame_len(data: bytes) -> int:
    """Byte length of the ONE zstd frame at the start of `data` (RFC 8878 §3.1.1).

    Walks only the frame header and the block headers (no decompression) and
    fails closed on anything that is not a zstd frame: a gzip / xz / lzma / lz4
    stream, a skippable or legacy frame, a reserved header bit or block type,
    or a truncated header, block or checksum.
    """
    check(data[:4] == ZSTD_FRAME_MAGIC, f"not a zstd frame (magic {data[:4].hex() or 'empty'}, want {ZSTD_FRAME_MAGIC.hex()})")
    check(len(data) >= 5, "zstd frame header is truncated")
    fhd = data[4]
    check(fhd & 0x08 == 0, "zstd frame header has its reserved bit set")
    single_segment = bool(fhd & 0x20)
    window_len = 0 if single_segment else 1
    dict_id_len = (0, 1, 2, 4)[fhd & 0x03]
    fcs_len = (1 if single_segment else 0, 2, 4, 8)[fhd >> 6]
    pos = 5 + window_len + dict_id_len + fcs_len
    while True:
        check(pos + 3 <= len(data), "zstd block header is truncated")
        block_header = int.from_bytes(data[pos : pos + 3], "little")
        pos += 3
        block_type, block_size = (block_header >> 1) & 0x03, block_header >> 3
        check(block_type != 3, "zstd block type is reserved")
        pos += 1 if block_type == 1 else block_size  # RLE blocks carry one byte
        check(pos <= len(data), "zstd block is truncated")
        if block_header & 0x01:
            break
    if fhd & 0x04:
        pos += 4  # Content_Checksum
    check(pos <= len(data), "zstd frame checksum is truncated")
    return pos


# Self-test hook: route `zstd_decompress` through the `zstd` CLI fallback even
# when a library decoder is importable (never set outside `run_self_test`).
_ZSTD_FORCE_CLI = False


def zstd_decompress_cli(frame: bytes, *, exact: bool = False) -> bytes:
    """`zstd` CLI fallback of `zstd_decompress`, at parity with libzstd.

    Astra R4 P1 (Rule 5): `zstd -d` auto-detects and happily decodes gzip / xz /
    lzma / lz4 input (`--format=zstd` only selects the COMPRESSION format; on
    zstd v1.5.7 `zstd -d --format=zstd` still exits 0 on a gzip stream) and it
    decodes concatenated frames, whereas Raft's `zstd::bulk::decompress`
    rejects non-zstd input with `Unknown frame descriptor`. So the input is
    bounded to exactly ONE zstd frame (`zstd_frame_len`) before the CLI ever
    sees it, matching the library paths' single-frame / `exact` semantics.
    """
    frame_len = zstd_frame_len(frame)
    check(not exact or frame_len == len(frame), "trailing bytes after the zstd frame")
    zstd_bin = shutil.which("zstd")
    check(zstd_bin is not None, "no zstd decoder available (need Python >= 3.14, `zstandard`, or `zstd`)")
    res = subprocess.run([str(zstd_bin), "-d", "-c", "-q"], input=frame[:frame_len], capture_output=True, check=False)
    check(res.returncode == 0, f"zstd decode failed: {res.stderr.decode(errors='replace').strip()}")
    return res.stdout


def zstd_compress(data: bytes) -> bytes:
    """Self-test helper: compresses `data` into one zstd frame."""
    try:
        from compression import zstd as stdlib_zstd  # Python >= 3.14
    except ImportError:
        stdlib_zstd = None
    if stdlib_zstd is not None:
        return stdlib_zstd.compress(data)
    try:
        import zstandard  # type: ignore[import-not-found]
    except ImportError:
        zstandard = None
    if zstandard is not None:
        return zstandard.ZstdCompressor().compress(data)
    zstd_bin = shutil.which("zstd")
    check(zstd_bin is not None, "no zstd encoder available for the self-test")
    res = subprocess.run([str(zstd_bin), "-c", "-q"], input=data, capture_output=True, check=False)
    check(res.returncode == 0, "zstd compress failed")
    return res.stdout


def decode_checkpoint_payload(blob: bytes) -> bytes:
    """Decodes a NON-canonically named compressed blob for plaintext scanning.

    An `RKHS` envelope is verified exactly like a published checkpoint
    (`decode_rkhs_snapshot`); a bare zstd frame is decompressed. Fails closed.
    """
    if blob.startswith(SNAPSHOT_MAGIC):
        return decode_rkhs_snapshot(blob)
    return zstd_decompress(blob)


# `rk-wal` ring segment naming (`crates/rk-wal/src/device.rs::parse_segment_name`):
# canonical `seg-NNNN.wal` (`u32` slot formatted with `{slot:04}`).
WAL_SEGMENT_PREFIX = "seg-"
WAL_SEGMENT_SUFFIX = ".wal"
WAL_SLOT_MAX = 2**32 - 1

# `rk-raft-store` checkpoint store naming (`checkpoint_file_name`):
# `checkpoint-<20-digit index>.chk` (published) / `.tmp` (in-flight write).
CHECKPOINT_NAME_PREFIX = "checkpoint-"
CHECKPOINT_SUFFIX = ".chk"
CHECKPOINT_TMP_SUFFIX = ".tmp"
# Reserved index of the HA hard-state sidecar (`ha::persist::HARD_STATE_INDEX`,
# `u64::MAX`): published through the SAME checkpoint store and naming, but it is
# the `"HL"` sidecar (`"HL" | term | vote | mark_term | mark_index | lineage |
# crc32c`), never a snapshot.
HARD_STATE_INDEX = 2**64 - 1
HARD_STATE_MAGIC = b"HL"
# Design C (`rk_raft_store::ha::durability`): `"HK"` carries the same fields and
# makes the two-slot mark file `hard-state.marks` (next to the sidecar, never a
# checkpoint name) REQUIRED: Raft refuses to start an `"HK"` replica whose mark
# file is missing, resized, of another version or has no valid slot.
HARD_STATE_MAGIC_MARKS = b"HK"
HARD_STATE_MAGICS = (HARD_STATE_MAGIC, HARD_STATE_MAGIC_MARKS)
HARD_STATE_LEN = 2 + 5 * 8 + 4
# `checkpoint::MARK_FILE_NAME` / `MARK_SLOT_LEN`; slot `g % 2` holds generation
# `g` as `"WM" | version u16 (=1) | g u64 | mark_term u64 | mark_index u64
# | lineage u64 | crc32c u32` (`persist::encode_mark_slot`), zero-padded.
MARK_FILE_NAME = "hard-state.marks"
MARK_SLOT_LEN = 4096
MARK_FILE_LEN = 2 * MARK_SLOT_LEN
MARK_SLOT_MAGIC = b"WM"
MARK_SLOT_VERSION = 1
MARK_REC_LEN = 2 + 2 + 4 * 8 + 4
# Inner checkpoint magic of every decoded `RKHS` payload (`encode_checkpoint`).
INNER_CHECKPOINT_MAGIC = b"RKCK"


def _crc32c_table() -> list[int]:
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC32C_TABLE = _crc32c_table()


def crc32c(data: bytes) -> int:
    """CRC32C (Castagnoli), as `rk_wal::crc32c`."""
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def is_wal_segment_name(name: str) -> bool:
    """True iff `name` is a canonical `rk-wal` ring segment (`seg-NNNN.wal`,
    mirroring `rk_wal::device::parse_segment_name`)."""
    if not (name.startswith(WAL_SEGMENT_PREFIX) and name.endswith(WAL_SEGMENT_SUFFIX)):
        return False
    digits = name[len(WAL_SEGMENT_PREFIX) : -len(WAL_SEGMENT_SUFFIX)]
    if len(digits) < 4 or not all("0" <= c <= "9" for c in digits):
        return False
    slot = int(digits)
    return slot <= WAL_SLOT_MAX and f"{slot:04d}" == digits


def parse_checkpoint_name(name: str) -> tuple[int, bool] | None:
    """`(index, is_tmp)` for a canonical checkpoint-store file name, else `None`
    (mirrors `rk_raft_store::checkpoint::parse_checkpoint_file_name`)."""
    if not name.startswith(CHECKPOINT_NAME_PREFIX):
        return None
    rest = name[len(CHECKPOINT_NAME_PREFIX):]
    if rest.endswith(CHECKPOINT_SUFFIX):
        digits, tmp = rest[: -len(CHECKPOINT_SUFFIX)], False
    elif rest.endswith(CHECKPOINT_TMP_SUFFIX):
        digits, tmp = rest[: -len(CHECKPOINT_TMP_SUFFIX)], True
    else:
        return None
    if len(digits) != 20 or not all("0" <= c <= "9" for c in digits):
        return None
    index = int(digits)
    if index > HARD_STATE_INDEX:
        return None
    return index, tmp


def verify_hard_state_sidecar(path: Path, data: bytes) -> bytes:
    """Fails closed unless `data` is a well-formed, CRC-valid `"HL"` / `"HK"`
    sidecar; returns its magic."""
    check(len(data) == HARD_STATE_LEN, f"hard-state sidecar {path} has {len(data)} bytes (expected {HARD_STATE_LEN})")
    check(data[:2] in HARD_STATE_MAGICS, f"hard-state sidecar {path} lacks the 'HL' / 'HK' magic")
    body, crc = data[:-4], int.from_bytes(data[-4:], "little")
    check(crc32c(body) == crc, f"hard-state sidecar {path} fails its CRC32C")
    return data[:2]


def verify_mark_file(path: Path, data: bytes) -> int:
    """Fails closed exactly where `persist::load_marks` refuses to start (wrong
    length, a slot of another format version, a slot holding the other slot's
    generation parity, both slots corrupt); returns the number of valid slots."""
    check(len(data) == MARK_FILE_LEN, f"hard-state mark file {path} has {len(data)} bytes (expected {MARK_FILE_LEN})")
    valid = torn = 0
    for slot in range(2):
        raw = data[slot * MARK_SLOT_LEN : (slot + 1) * MARK_SLOT_LEN]
        if not any(raw):
            continue
        version = int.from_bytes(raw[2:4], "little")
        check(
            raw[:2] != MARK_SLOT_MAGIC or version in (0, MARK_SLOT_VERSION),
            f"hard-state mark file {path} slot {slot} has format version {version}",
        )
        rec = raw[:MARK_REC_LEN]
        generation = int.from_bytes(rec[4:12], "little")
        sealed = crc32c(rec[:-4]) == int.from_bytes(rec[-4:], "little")
        if rec[:2] == MARK_SLOT_MAGIC and version == MARK_SLOT_VERSION and sealed and generation:
            check(generation % 2 == slot, f"hard-state mark file {path} slot {slot} holds generation {generation}")
            valid += 1
        else:
            torn += 1
    check(torn < 2, f"both slots of hard-state mark file {path} are corrupt")
    return valid


# `rk_raft_store::ha::snapshot` envelope (`envelope` / `decode_snapshot_meta`),
# all integers little-endian:
#   "RKHS" | version u16 (=1) | flags u16 | cluster_id u64 | index u64 | term u64
#   | wal_floor u64 | [min_replay_lsn u64 != 0 if flags & 2]
#   | [lineage_id u64 != 0 if flags & 4] | raw_len u64 | z_len u64
#   | membership (n_voters u32 | n_learners u32 | ids u64...) | payload_crc u32
#   | header_crc u32 (crc32c of every byte before it) | z_len bytes of zstd
# and nothing after the payload; crc32c(payload) == payload_crc; the payload
# decompresses to EXACTLY raw_len bytes of an `RKCK` checkpoint whose
# (applied_index, term) equal the header's (index, term).
SNAPSHOT_VERSION = 1
SNAPSHOT_FLAG_REQUIRES_RESET = 1
SNAPSHOT_FLAG_MIN_REPLAY = 2
SNAPSHOT_FLAG_LINEAGE = 4
SNAPSHOT_FLAG_AUTHORITATIVE_MEMBERSHIP = 8
SNAPSHOT_KNOWN_FLAGS = 15
MAX_MEMBERS = 64  # `ha::conf::MAX_MEMBERS`
MAX_SNAPSHOT_RAW_BYTES = 8 << 30  # `checkpoint::DEFAULT_MAX_CHECKPOINT_BYTES`
# `rk_raft_store::checkpoint` (`decode_checkpoint`), all little-endian:
#   "RKCK" | version u16 (1|2) | flags u16 (=0) | term u64 | applied_index u64
#   | current_rev u64 | compacted_rev u64 | entry_count u64
#   | entry_count x (key: len u32 + bytes, value: len u32 + bytes,
#                    create_rev u64, mod_rev u64, version u64)
#   | crc32c u32 (of every byte before it)
CHECKPOINT_VERSIONS = (1, 2)
INITIAL_REVISION = 1_000_000_000_000  # `rk_store_api::INITIAL_REVISION`
MAX_REVISION = 9_999_999_999_999  # `rk_store_api::MAX_REVISION`
MAX_KEY_VERSION = 2**64 - 2  # `rk_mvcc_cacher::MAX_KEY_VERSION`


class _Rd:
    """Bounds-checked little-endian reader (mirrors `codec::Reader` / `wire::Rd`)."""

    def __init__(self, buf: bytes, what: str) -> None:
        self.buf, self.pos, self.what = buf, 0, what

    def take(self, n: int) -> bytes:
        check(0 <= n <= len(self.buf) - self.pos, f"{self.what} is truncated")
        out = self.buf[self.pos : self.pos + n]
        self.pos += n
        return out

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "little")

    def finish(self) -> None:
        check(self.pos == len(self.buf), f"{self.what} has trailing bytes")


def decode_rkck_checkpoint(raw: bytes) -> tuple[int, int]:
    """Fully verifies an `RKCK` checkpoint; returns `(term, applied_index)`."""
    check(len(raw) >= 4, "RKCK checkpoint is truncated")
    body, crc = raw[:-4], int.from_bytes(raw[-4:], "little")
    check(crc32c(body) == crc, "RKCK checkpoint fails its CRC32C")
    r = _Rd(body, "RKCK checkpoint")
    check(r.take(4) == INNER_CHECKPOINT_MAGIC, "RKCK checkpoint has a bad magic")
    version = r.u16()
    check(version in CHECKPOINT_VERSIONS, f"RKCK checkpoint has unknown version {version}")
    flags = r.u16()
    check(
        flags == 0 or (version == 2 and flags == 1),
        f"RKCK checkpoint has unknown flags {flags:#x}",
    )
    term, applied_index, current_rev, compacted_rev = r.u64(), r.u64(), r.u64(), r.u64()
    check(
        INITIAL_REVISION <= current_rev <= MAX_REVISION and compacted_rev <= current_rev,
        "RKCK checkpoint revisions are invalid",
    )
    count = r.u64()
    prev_key: bytes | None = None
    for _ in range(count):
        key = r.take(r.u32())
        r.take(r.u32())  # value
        create_rev, mod_rev, kv_version = r.u64(), r.u64(), r.u64()
        check(
            INITIAL_REVISION < create_rev <= mod_rev <= current_rev and 1 <= kv_version <= MAX_KEY_VERSION,
            "RKCK checkpoint entry revisions are invalid",
        )
        check(prev_key is None or prev_key < key, "RKCK checkpoint keys are not strictly ascending")
        prev_key = key
    if flags == 1:
        ttl_count = r.u64()
        check(1 <= ttl_count <= count, f"RKCK checkpoint has invalid TTL count {ttl_count}")
        prev_idx: int | None = None
        for _ in range(ttl_count):
            idx, ttl_secs = r.u64(), r.u32()
            check(idx < count and ttl_secs > 0, f"RKCK checkpoint has invalid TTL entry ({idx}, {ttl_secs})")
            check(
                prev_idx is None or prev_idx < idx,
                "RKCK checkpoint TTL indices are not strictly ascending",
            )
            prev_idx = idx
    r.finish()
    return term, applied_index


def decode_rkhs_snapshot(data: bytes) -> bytes:
    """Fully verifies an `RKHS` HA snapshot exactly as `ha::snapshot::decode_snapshot`
    does and returns the decompressed `RKCK` checkpoint bytes. Fails closed."""
    return decode_rkhs_snapshot_indexed(data)[1]


def decode_rkhs_snapshot_indexed(data: bytes) -> tuple[int, bytes]:
    """`decode_rkhs_snapshot`, also returning the verified applied index (the
    header `index`, already proven equal to the inner `RKCK` applied_index)."""
    r = _Rd(data, "RKHS snapshot")
    check(r.take(4) == SNAPSHOT_MAGIC, "RKHS snapshot has a bad magic")
    version = r.u16()
    check(version == SNAPSHOT_VERSION, f"RKHS snapshot has unknown version {version}")
    flags = r.u16()
    check(flags & ~SNAPSHOT_KNOWN_FLAGS == 0, f"RKHS snapshot has unknown flags {flags:#x}")
    _cluster_id, index, term, _wal_floor = r.u64(), r.u64(), r.u64(), r.u64()
    if flags & SNAPSHOT_FLAG_MIN_REPLAY:
        check(r.u64() != 0, "RKHS snapshot min_replay_lsn is 0")
    if flags & SNAPSHOT_FLAG_LINEAGE:
        check(r.u64() != 0, "RKHS snapshot lineage_id is 0")
    raw_len, z_len = r.u64(), r.u64()
    n_voters, n_learners = r.u32(), r.u32()
    check(n_voters + n_learners <= MAX_MEMBERS, "RKHS snapshot membership too large")
    voters = [r.u64() for _ in range(n_voters)]
    learners = [r.u64() for _ in range(n_learners)]
    for ids in (voters, learners):
        check(all(a < b for a, b in zip(ids, ids[1:])), "RKHS snapshot membership not sorted")
    check(0 not in voters and 0 not in learners, "RKHS snapshot membership has id 0")
    check(not set(voters) & set(learners), "RKHS snapshot member is both voter and learner")
    payload_crc = r.u32()
    header_len = r.pos
    header_crc = r.u32()
    check(crc32c(data[:header_len]) == header_crc, "RKHS snapshot header fails its CRC32C")
    payload = r.take(z_len)
    r.finish()
    check(crc32c(payload) == payload_crc, "RKHS snapshot payload fails its CRC32C")
    check(raw_len <= MAX_SNAPSHOT_RAW_BYTES, f"RKHS snapshot raw_len {raw_len} exceeds the cap")
    raw = zstd_decompress(payload, exact=True)
    check(len(raw) == raw_len, f"RKHS snapshot raw length {len(raw)} != header raw_len {raw_len}")
    ck_term, ck_index = decode_rkck_checkpoint(raw)
    check(
        (ck_index, ck_term) == (index, term),
        "RKHS snapshot header differs from its checkpoint",
    )
    return index, raw


def encode_rkck_checkpoint(
    term: int,
    applied_index: int,
    entries: list[tuple[bytes, bytes]],
    *,
    ttls: list[tuple[int, int]] | None = None,
) -> bytes:
    """Self-test helper: a genuine `RKCK` checkpoint (`encode_checkpoint`) of
    `entries` (ascending keys), each at its own revision above `INITIAL_REVISION`,
    with an optional `CHECKPOINT_FLAG_TTLS` (`flags == 1`) TTL table."""
    current_rev = INITIAL_REVISION + len(entries)
    flags = 1 if ttls else 0
    out = bytearray(INNER_CHECKPOINT_MAGIC)
    out += (2).to_bytes(2, "little") + flags.to_bytes(2, "little")
    for v in (term, applied_index, current_rev, 0, len(entries)):
        out += v.to_bytes(8, "little")
    for i, (key, value) in enumerate(entries, start=1):
        out += len(key).to_bytes(4, "little") + key + len(value).to_bytes(4, "little") + value
        for v in (INITIAL_REVISION + i, INITIAL_REVISION + i, 1):
            out += v.to_bytes(8, "little")
    if ttls:
        out += len(ttls).to_bytes(8, "little")
        for idx, ttl_secs in ttls:
            out += idx.to_bytes(8, "little") + ttl_secs.to_bytes(4, "little")
    return bytes(out) + crc32c(bytes(out)).to_bytes(4, "little")


def encode_rkhs_snapshot(
    raw: bytes,
    index: int,
    term: int,
    *,
    version: int = SNAPSHOT_VERSION,
    lineage_id: int = 0x5EED,
    z: bytes | None = None,
    raw_len: int | None = None,
) -> bytes:
    """Self-test helper: a genuine `RKHS` envelope (`ha::snapshot::envelope`)
    around zstd(`raw`); the keyword overrides forge malformed ones."""
    z = zstd_compress(raw) if z is None else z
    flags = SNAPSHOT_FLAG_MIN_REPLAY | (SNAPSHOT_FLAG_LINEAGE if lineage_id else 0)
    out = bytearray(SNAPSHOT_MAGIC)
    out += version.to_bytes(2, "little") + flags.to_bytes(2, "little")
    for v in (0xC1C1, index, term, 3, 1):  # cluster_id, index, term, wal_floor, min_replay_lsn
        out += v.to_bytes(8, "little")
    if lineage_id:
        out += lineage_id.to_bytes(8, "little")
    out += (len(raw) if raw_len is None else raw_len).to_bytes(8, "little") + len(z).to_bytes(8, "little")
    out += (3).to_bytes(4, "little") + (0).to_bytes(4, "little")
    for voter in VOTER_IDS:
        out += voter.to_bytes(8, "little")
    out += crc32c(z).to_bytes(4, "little")
    out += crc32c(bytes(out)).to_bytes(4, "little")
    return bytes(out) + z


def decode_published_checkpoint(path: Path, data: bytes, index: int) -> bytes:
    """Decodes a PUBLISHED `checkpoint-<index>.chk` snapshot or fails closed.

    Identification is by canonical file name, never by content: a truncated,
    garbage or otherwise unreadable published checkpoint is a gate FAILURE, not
    a skipped file. HA snapshots are always the `RKHS` envelope around a
    zstd-compressed `RKCK` checkpoint, verified field-for-field as Raft does
    (`decode_rkhs_snapshot`): header + payload CRC32C, version, flags, exact
    lengths, membership, and the inner checkpoint's CRC and structure.

    Astra R4 P1 (Rule 5): the decoded applied index MUST equal the `<index>` in
    the file name, exactly as `ha::snapshot` load does (`meta.index != index`
    -> fail closed "snapshot stored under another index"); a misfiled snapshot
    is never loaded by Raft, so it is a gate FAILURE, never evidence.
    """
    check(
        data.startswith(SNAPSHOT_MAGIC),
        f"published checkpoint {path} is not an {SNAPSHOT_MAGIC.decode()} HA snapshot ({len(data)} bytes, starts {data[:8]!r})",
    )
    try:
        applied_index, raw = decode_rkhs_snapshot_indexed(data)
    except GateError as e:
        raise GateError(f"published checkpoint {path} cannot be decoded: {e}") from e
    check(
        applied_index == index,
        f"published checkpoint {path} holds applied index {applied_index} but is stored under index {index} "
        "(Raft fails closed: snapshot stored under another index)",
    )
    return raw


def envelope_near_key(blob: bytes, key: bytes) -> bool:
    """True if a KMS v2 envelope prefix sits within `ENVELOPE_WINDOW` bytes of `key`."""
    pos = blob.find(key)
    while pos != -1:
        lo = max(0, pos - ENVELOPE_WINDOW)
        hi = pos + len(key) + ENVELOPE_WINDOW
        if KMS_ENVELOPE_PREFIX in blob[lo:hi]:
            return True
        pos = blob.find(key, pos + 1)
    return False


def inspect_encrypted_store(
    store_dir: Path,
    sentinels: list[bytes],
    secret_key: bytes,
) -> dict[str, Any]:
    """Fail-closed encryption-at-rest inspection of one voter's HA store dir.

    Requires `store_dir/wal` to hold readable, non-empty WAL segments. Every
    PUBLISHED checkpoint is identified by its canonical file name
    (`checkpoint-<20 digits>.chk`, see `parse_checkpoint_name`) and MUST decode
    (`RKHS` envelope -> zstd -> `RKCK`), otherwise the gate fails closed; the
    reserved hard-state sidecar index is verified as an `"HL"` / `"HK"` sidecar
    instead (an `"HK"` one also needs a valid `hard-state.marks`, design C);
    any other `*.chk` / `checkpoint-*` name fails closed. Other files that look
    compressed (`RKHS` / zstd magic) are decoded and scanned too (never
    evidence: Raft never loads them). Asserts ZERO plaintext
    `sentinels` in raw files and decoded checkpoints, and a KMS v2 envelope next
    to `secret_key` in a WAL segment or decoded published checkpoint.
    """
    check(store_dir.is_dir(), f"HA store dir missing: {store_dir}")
    wal_dir = store_dir / "wal"
    checkpoints_dir = store_dir / "checkpoints"
    check(wal_dir.is_dir(), f"HA WAL dir missing: {wal_dir}")
    summary: dict[str, Any] = {
        "wal_segments": 0,
        "checkpoints_decoded": 0,
        "hard_state_sidecars": 0,
        "hk_sidecars": 0,
        "hard_state_mark_files": 0,
        "mark_slots_valid": 0,
        "checkpoint_tmp_files": 0,
        "files": 0,
        "envelope_found_in": [],
    }
    def _walk_error(err: OSError) -> None:
        raise GateError(f"unreadable directory under {store_dir}: {err}")

    for dirpath, _dirnames, filenames in os.walk(store_dir, onerror=_walk_error):
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink() or not path.is_file():
                continue
            try:
                data = path.read_bytes()
            except OSError as e:
                raise GateError(f"unreadable store file {path}: {e}") from e
            summary["files"] += 1
            blobs: list[tuple[str, bytes]] = [("raw", data)]
            is_wal_segment = path.parent == wal_dir and is_wal_segment_name(name)
            if is_wal_segment and data:
                summary["wal_segments"] += 1
            if path.parent == checkpoints_dir:
                parsed = parse_checkpoint_name(name)
                if parsed is None and name == MARK_FILE_NAME:
                    # Design-C mark file: raw scan only (never a snapshot).
                    summary["mark_slots_valid"] += verify_mark_file(path, data)
                    summary["hard_state_mark_files"] += 1
                elif parsed is None:
                    check(
                        not name.endswith(CHECKPOINT_SUFFIX) and not name.startswith(CHECKPOINT_NAME_PREFIX),
                        f"non-canonical checkpoint file name {path} (expected {CHECKPOINT_NAME_PREFIX}<20 digits>{CHECKPOINT_SUFFIX})",
                    )
                    if data.startswith(SNAPSHOT_MAGIC) or data.startswith(ZSTD_FRAME_MAGIC):
                        # Scanned for plaintext only: Raft never loads a
                        # non-canonically named blob, so it is never envelope evidence.
                        blobs.append(("decoded-blob", decode_checkpoint_payload(data)))
                elif parsed[1]:
                    # In-flight `.tmp` write (never loaded; swept on open): raw scan only.
                    summary["checkpoint_tmp_files"] += 1
                elif parsed[0] == HARD_STATE_INDEX:
                    if verify_hard_state_sidecar(path, data) == HARD_STATE_MAGIC_MARKS:
                        summary["hk_sidecars"] += 1
                    summary["hard_state_sidecars"] += 1
                else:
                    blobs.append(("decoded-checkpoint", decode_published_checkpoint(path, data, parsed[0])))
                    summary["checkpoints_decoded"] += 1
            elif data.startswith(SNAPSHOT_MAGIC) or data.startswith(ZSTD_FRAME_MAGIC):
                # Raft only loads published checkpoints directly under `checkpoints/`;
                # misplaced compressed files are still scanned for plaintext, never evidence.
                blobs.append(("decoded-blob", decode_checkpoint_payload(data)))
            for kind, blob in blobs:
                for needle in sentinels:
                    check(needle not in blob, f"plaintext Secret bytes found in {kind} {path}")
                evidence = (kind == "decoded-checkpoint" and path.parent == checkpoints_dir) or (
                    kind == "raw" and is_wal_segment
                )
                if evidence and envelope_near_key(blob, secret_key):
                    summary["envelope_found_in"].append(f"{kind}:{path.relative_to(store_dir)}")
    check(
        summary["hk_sidecars"] == 0 or (summary["hard_state_mark_files"] == 1 and summary["mark_slots_valid"] > 0),
        f"'HK' hard-state sidecar under {checkpoints_dir} without a valid {MARK_FILE_NAME} (the replica refuses to start)",
    )
    check(summary["wal_segments"] > 0, f"no readable WAL segments under {wal_dir}")
    check(
        bool(summary["envelope_found_in"]),
        f"no KMS envelope ({KMS_ENVELOPE_PREFIX.decode()}) found for {secret_key.decode()} in WAL segments or decoded checkpoints under {store_dir}",
    )
    return summary


def host_ipv4() -> str | None:
    """Primary non-loopback IPv4 (route lookup; `/proc/net/fib_trie` fallback)."""
    def usable(ip: str) -> bool:
        try:
            a = ipaddress.IPv4Address(ip)
        except ValueError:
            return False
        return not (a.is_unspecified or a.is_loopback or a.is_link_local or a.is_multicast or ip == "255.255.255.255")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if usable(ip):
                return ip
    except OSError:
        pass
    try:
        lines = Path("/proc/net/fib_trie").read_text().splitlines()
    except OSError:
        return None
    prev = ""
    for line in lines:
        t = line.strip()
        if t.startswith("/32 host LOCAL"):
            if usable(prev):
                return prev
        else:
            prev = t.lstrip("|-+ ")
    return None


def rewrite_kubeconfig_server(kubeconfig_yaml: str, new_server_url: str) -> str:
    """Replaces the `server:` URL line in an admin.kubeconfig YAML string."""
    out_lines: list[str] = []
    replaced = False
    for line in kubeconfig_yaml.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith("server:"):
            indent = line[: len(line) - len(stripped)]
            ending = "\n" if line.endswith("\n") else ""
            out_lines.append(f"{indent}server: {new_server_url}{ending}")
            replaced = True
        else:
            out_lines.append(line)
    check(replaced, "kubeconfig did not contain a `server:` entry")
    return "".join(out_lines)


def build_ssl_context(pki_dir: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(pki_dir / "ca.crt"))
    ctx.load_cert_chain(
        certfile=str(pki_dir / "admin.crt"),
        keyfile=str(pki_dir / "admin.key"),
    )
    return ctx


def https_request(
    port: int,
    method: str,
    path: str,
    ctx: ssl.SSLContext,
    body: bytes | None = None,
    timeout: float = 5.0,
    host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    try:
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def run_kubectl(
    kubectl_bin: Path,
    kubeconfig: Path,
    args: list[str],
    stdin_text: str | None = None,
    timeout: float = 20.0,
) -> subprocess.CompletedProcess[str]:
    cmd = [str(kubectl_bin), f"--kubeconfig={kubeconfig}", *args]
    return subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def terminate_pgroup(proc: subprocess.Popen[bytes], grace: float = SIGTERM_GRACE_S) -> dict[str, Any]:
    """SIGTERMs a child's process group and records HOW it stopped.

    Escalates to SIGKILL only after `grace` seconds; the returned record states
    whether the child had already exited (crash), its exit status, and whether
    the SIGTERM timed out / needed SIGKILL, so the verdict can require a clean
    exit-0 shutdown.
    """
    result: dict[str, Any] = {
        "already_exited": False,
        "exit_code": None,
        "sigterm_timed_out": False,
        "sigkill_escalation": False,
        "reap_timed_out": False,
    }
    rc = proc.poll()
    if rc is not None:
        result["already_exited"] = True
        result["exit_code"] = rc
        return result
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        result["exit_code"] = proc.wait(timeout=grace)
        return result
    except subprocess.TimeoutExpired:
        result["sigterm_timed_out"] = True
    result["sigkill_escalation"] = True
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        result["exit_code"] = proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        result["reap_timed_out"] = True
    return result


def shutdown_failures(records: dict[int, dict[str, Any]]) -> list[str]:
    """Every surviving voter must have exited 0 on SIGTERM within the grace period."""
    failures: list[str] = []
    for vid, rec in sorted(records.items()):
        if rec.get("already_exited"):
            failures.append(f"voter {vid} was not running at teardown (crashed, exit {rec.get('exit_code')})")
        elif rec.get("sigterm_timed_out") or rec.get("sigkill_escalation") or rec.get("reap_timed_out"):
            failures.append(f"voter {vid} hung on SIGTERM and needed SIGKILL (exit {rec.get('exit_code')})")
        elif rec.get("exit_code") != 0:
            failures.append(f"voter {vid} exited {rec.get('exit_code')} on SIGTERM (expected 0)")
    return failures


def kill_pgroup_sigkill(proc: subprocess.Popen[bytes]) -> None:
    """Immediately SIGKILLs a child process group and reaps it."""
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def resolve_server_binary(bin_dir: str | None) -> Path:
    base = bin_dir or os.environ.get("RK_SERVER_HA_BIN_DIR")
    if base:
        candidate = Path(base) / "rustkube-server-single"
    else:
        target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(REPO_ROOT / "target")))
        candidate = target_dir / "release" / "rustkube-server-single"
    check(candidate.is_file() and os.access(candidate, os.X_OK), f"missing executable binary: {candidate}")
    return candidate


def get_json(port: int, path: str, ctx: ssl.SSLContext, host: str = "127.0.0.1") -> dict[str, Any] | None:
    try:
        code, _, raw = https_request(port, "GET", path, ctx, timeout=3.0, host=host)
    except OSError:
        return None
    if code != 200:
        return None
    try:
        obj = json.loads(raw.decode())
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def published_kubernetes_endpoints(ep: dict[str, Any], es: dict[str, Any]) -> tuple[set[tuple[str, int]], set[tuple[str, int]]]:
    """(`Endpoints`, `EndpointSlice`) `default/kubernetes` (ip, port) pairs."""
    ep_pairs: set[tuple[str, int]] = set()
    for subset in ep.get("subsets") or []:
        ports = [int(p.get("port", 0)) for p in subset.get("ports") or []]
        for addr in subset.get("addresses") or []:
            for port in ports:
                ep_pairs.add((str(addr.get("ip", "")), port))
    es_pairs: set[tuple[str, int]] = set()
    es_ports = [int(p.get("port", 0)) for p in es.get("ports") or []]
    for endpoint in es.get("endpoints") or []:
        for addr in endpoint.get("addresses") or []:
            for port in es_ports:
                es_pairs.add((str(addr), port))
    return ep_pairs, es_pairs


def wait_kubernetes_endpoints(
    query_port: int,
    ctx: ssl.SSLContext,
    want: tuple[str, int],
    timeout: float = 15.0,
) -> tuple[set[tuple[str, int]], set[tuple[str, int]]]:
    """Polls until `default/kubernetes` Endpoints AND EndpointSlice publish exactly `want`."""
    deadline = time.monotonic() + timeout
    seen: tuple[set[tuple[str, int]], set[tuple[str, int]]] = (set(), set())
    while time.monotonic() < deadline:
        ep = get_json(query_port, "/api/v1/namespaces/default/endpoints/kubernetes", ctx)
        es = get_json(query_port, "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes", ctx)
        if ep is not None and es is not None:
            seen = published_kubernetes_endpoints(ep, es)
            if seen[0] == {want} and seen[1] == {want}:
                return seen
        time.sleep(0.1)
    raise GateError(f"default/kubernetes Endpoints/EndpointSlice did not converge to {want}: endpoints={seen[0]} slice={seen[1]}")


def new_report(binary: str = "", kubectl: str = "") -> dict[str, Any]:
    return {
        "gate": "rustkube-server-ha",
        "kubectl": kubectl,
        "binary": binary,
        "ok": False,
        "checks": {},
    }


def run_live_gate(args: argparse.Namespace, report: dict[str, Any]) -> None:
    """Runs the live gate, filling `report`; sets `report["ok"]` ONLY after every
    check AND a clean SIGTERM teardown of every surviving voter passed."""
    binary = resolve_server_binary(args.bin_dir)
    kubectl_bin = skew_install.resolve(
        skew_install.default_cache_dir(),
        "kubectl",
        KUBECTL_SLOT,
        auto_install=not args.no_download,
    )
    report["binary"] = str(binary)
    report["kubectl"] = str(kubectl_bin)
    host_ip = host_ipv4()
    check(host_ip is not None, "no usable non-loopback host IPv4: cannot verify default/kubernetes Service endpoints")
    report["checks"]["host_ip"] = host_ip

    procs: dict[int, subprocess.Popen[bytes]] = {}
    log_files: list[Any] = []
    sentinel = "rk-server-ha-gate-secret-9988776655"
    sentinels = [sentinel.encode(), base64.b64encode(sentinel.encode())]

    with tempfile.TemporaryDirectory(prefix="rk-server-ha-") as tmp:
        root = Path(tmp)
        pki_dir = root / "pki"
        kms_key = root / "kms.key"
        kms_key.write_bytes(os.urandom(32))
        os.chmod(kms_key, 0o600)

        pki_res = subprocess.run(
            [str(binary), "ha-pki", "--out", str(pki_dir), "--voters", "1,2,3"],
            capture_output=True,
            text=True,
            check=False,
        )
        check(pki_res.returncode == 0, f"ha-pki failed: {pki_res.stderr}")

        raft_ports = {i: free_port() for i in VOTER_IDS}
        api_ports = {i: free_port() for i in VOTER_IDS}
        data_dirs = {i: root / f"node-{i}" for i in VOTER_IDS}
        initial_cluster = ",".join(f"{i}=127.0.0.1:{raft_ports[i]}" for i in VOTER_IDS)
        checks_passed = False
        shutdown_records: dict[int, dict[str, Any]] = {}

        try:
            for i in VOTER_IDS:
                log_path = root / f"node-{i}.log"
                lf = open(log_path, "wb")
                log_files.append(lf)
                cmd = [
                    str(binary),
                    "server",
                    "--ha-cluster",
                    "--disable-agent",
                    "--no-metrics",
                    "--wal-fdatasync",
                    "--wal-segment-mib",
                    "4",
                    "--wal-slots",
                    "4",
                    "--allow-volatile-wal",
                    "--raft-tick-ms",
                    "50",
                    "--leader-elect-lease-duration-ms",
                    "2000",
                    "--leader-elect-renew-deadline-ms",
                    "1500",
                    "--leader-elect-retry-period-ms",
                    "400",
                    "--node-id",
                    str(i),
                    "--node-name",
                    f"cp-{i}",
                    "--initial-cluster",
                    initial_cluster,
                    # Wildcard listener + routable --node-ip: every voter
                    # publishes `<host-ip>:<its port>` behind default/kubernetes.
                    "--bind-addr",
                    f"0.0.0.0:{api_ports[i]}",
                    "--node-ip",
                    str(host_ip),
                    "--data-dir",
                    str(data_dirs[i]),
                    "--pki-dir",
                    str(pki_dir),
                    "--kms-key-file",
                    str(kms_key),
                ]
                procs[i] = subprocess.Popen(
                    cmd,
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )

            ssl_ctx = build_ssl_context(pki_dir)

            # 1. Wait for all 3 voters to reach /readyz == 200 and elect 1 Raft leader.
            deadline = time.monotonic() + 25.0
            leader_id = 0
            while time.monotonic() < deadline:
                ready = 0
                leaders: list[int] = []
                for i in VOTER_IDS:
                    try:
                        code, _, _ = https_request(api_ports[i], "GET", "/readyz", ssl_ctx, timeout=2.0)
                        if code == 200:
                            ready += 1
                        scode, _, sraw = https_request(api_ports[i], "GET", "/raft/status", ssl_ctx, timeout=2.0)
                        if scode == 200:
                            st = json.loads(sraw.decode())
                            if st.get("role") == "leader":
                                leaders.append(i)
                    except OSError:
                        pass
                if ready == 3 and len(leaders) == 1:
                    leader_id = leaders[0]
                    break
                time.sleep(0.1)
            check(leader_id in VOTER_IDS, "3-voter HA control plane did not elect 1 leader and reach /readyz")
            followers = [i for i in VOTER_IDS if i != leader_id]
            report["checks"]["initial_leader"] = leader_id

            # Build per-node kubeconfigs by rewriting node-1's shared admin.kubeconfig URL
            # (proves identical shared CA + admin cert work on every voter!).
            base_kc = (data_dirs[1] / "admin.kubeconfig").read_text()
            kcs: dict[int, Path] = {}
            for i in VOTER_IDS:
                p = root / f"voter-{i}.kubeconfig"
                p.write_text(rewrite_kubeconfig_server(base_kc, f"https://127.0.0.1:{api_ports[i]}"))
                os.chmod(p, 0o600)
                kcs[i] = p

            # 2. Verify `--disable-agent`: zero Nodes registered.
            nodes_res = run_kubectl(kubectl_bin, kcs[leader_id], ["get", "nodes", "-o", "json"])
            check(nodes_res.returncode == 0, f"kubectl get nodes failed: {nodes_res.stderr}")
            nodes_obj = json.loads(nodes_res.stdout)
            check(len(nodes_obj.get("items", [])) == 0, f"expected 0 nodes with --disable-agent, got {nodes_obj}")
            report["checks"]["disable_agent_zero_nodes"] = True

            # 3. Verify a follower write is forwarded to the Raft leader (201),
            #    visible on the follower + leader, and a duplicate is a 409.
            cm_payload = json.dumps({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "follower-probe", "namespace": "default"},
                "data": {"k": "via-follower"},
            }).encode()
            fcode, _fhdrs, fbody = https_request(
                api_ports[followers[0]],
                "POST",
                "/api/v1/namespaces/default/configmaps",
                ssl_ctx,
                body=cm_payload,
            )
            check(fcode == 201, f"expected forwarded follower write 201, got {fcode}: {fbody!r}")
            for vid in (followers[0], leader_id):
                gcode, _ghdrs, gbody = https_request(
                    api_ports[vid],
                    "GET",
                    "/api/v1/namespaces/default/configmaps/follower-probe",
                    ssl_ctx,
                )
                check(gcode == 200, f"forwarded ConfigMap not readable on voter {vid}: {gcode} {gbody!r}")
                check(b"via-follower" in gbody, f"forwarded ConfigMap data mismatch on voter {vid}: {gbody!r}")
            dcode, _dhdrs, dbody = https_request(
                api_ports[followers[1]],
                "POST",
                "/api/v1/namespaces/default/configmaps",
                ssl_ctx,
                body=cm_payload,
            )
            check(dcode == 409, f"expected 409 on duplicate forwarded create, got {dcode}: {dbody!r}")
            report["checks"]["follower_write_forwarded"] = True

            # 4. Leader CRUD + KMS-encrypted Secret + CRD + Custom Resource via pinned kubectl v1.37.3.
            cm_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["create", "configmap", "ha-gate-cm", "--from-literal=mode=ha"],
            )
            check(cm_res.returncode == 0, f"kubectl create configmap failed: {cm_res.stderr}")

            sec_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["create", "secret", "generic", SECRET_NAME, f"--from-literal=key={sentinel}"],
            )
            check(sec_res.returncode == 0, f"kubectl create secret failed: {sec_res.stderr}")

            crd_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["apply", "-f", "-"],
                stdin_text=WIDGET_CRD_YAML,
            )
            check(crd_res.returncode == 0, f"kubectl apply CRD failed: {crd_res.stderr}")

            cr_res = run_kubectl(
                kubectl_bin,
                kcs[leader_id],
                ["apply", "-f", "-"],
                stdin_text=WIDGET_CR_YAML,
            )
            check(cr_res.returncode == 0, f"kubectl apply Widget CR failed: {cr_res.stderr}")
            report["checks"]["leader_crud_crd_secret"] = True

            # 5. Linearizable reads on BOTH followers via pinned kubectl v1.37.3!
            for fid in followers:
                got_cm = run_kubectl(kubectl_bin, kcs[fid], ["get", "configmap", "ha-gate-cm", "-o", "json"])
                check(got_cm.returncode == 0, f"follower {fid} get cm failed: {got_cm.stderr}")
                check(json.loads(got_cm.stdout)["data"]["mode"] == "ha", f"follower {fid} stale cm")

                got_sec = run_kubectl(kubectl_bin, kcs[fid], ["get", "secret", SECRET_NAME, "-o", "json"])
                check(got_sec.returncode == 0, f"follower {fid} get secret failed: {got_sec.stderr}")
                decoded = base64.b64decode(json.loads(got_sec.stdout)["data"]["key"]).decode()
                check(decoded == sentinel, f"follower {fid} secret mismatch")

                got_cr = run_kubectl(kubectl_bin, kcs[fid], ["get", "widget", "alpha", "-o", "json"])
                check(got_cr.returncode == 0, f"follower {fid} get widget failed: {got_cr.stderr}")
                cr_json = json.loads(got_cr.stdout)
                check(cr_json["spec"]["color"] == "indigo" and cr_json["spec"]["size"] == 5, f"follower {fid} widget mismatch")
            report["checks"]["follower_linearizable_reads"] = True

            # 6. Encryption at rest on EVERY voter: required WAL, decoded zstd
            #    checkpoints, zero plaintext, and a positive KMS envelope.
            report["checks"]["kms_at_rest_live"] = {
                str(i): inspect_encrypted_store(data_dirs[i] / "ha", sentinels, SECRET_STORAGE_KEY)
                for i in VOTER_IDS
            }

            # 7. Verify single active controller-manager & scheduler Lease holders.
            lease_deadline = time.monotonic() + 10.0
            cm_holder = ""
            sched_holder = ""
            while time.monotonic() < lease_deadline:
                r1 = run_kubectl(kubectl_bin, kcs[leader_id], ["get", "lease", "-n", "kube-system", "kube-controller-manager", "-o", "json"])
                r2 = run_kubectl(kubectl_bin, kcs[leader_id], ["get", "lease", "-n", "kube-system", "kube-scheduler", "-o", "json"])
                if r1.returncode == 0 and r2.returncode == 0:
                    cm_holder = json.loads(r1.stdout).get("spec", {}).get("holderIdentity", "")
                    sched_holder = json.loads(r2.stdout).get("spec", {}).get("holderIdentity", "")
                    if cm_holder and sched_holder:
                        break
                time.sleep(0.1)
            check(cm_holder.startswith(f"node-{leader_id}-"), f"unexpected controller-manager Lease holder: {cm_holder!r}")
            check(sched_holder.startswith(f"node-{leader_id}-"), f"unexpected scheduler Lease holder: {sched_holder!r}")
            report["checks"]["lease_holders_before"] = {"cm": cm_holder, "scheduler": sched_holder}

            # 7b. `default/kubernetes` publishes the CURRENT leader's endpoint.
            wait_kubernetes_endpoints(api_ports[leader_id], ssl_ctx, (str(host_ip), api_ports[leader_id]))
            report["checks"]["kubernetes_endpoints_before"] = f"{host_ip}:{api_ports[leader_id]}"

            # 8. Leader SIGKILL failover (< 5.0s)!
            t_kill = time.monotonic()
            kill_pgroup_sigkill(procs.pop(leader_id))

            new_leader_id = 0
            while time.monotonic() - t_kill < FAILOVER_BUDGET_S:
                for fid in followers:
                    try:
                        scode, _, sraw = https_request(api_ports[fid], "GET", "/raft/status", ssl_ctx, timeout=1.0)
                        if scode == 200 and json.loads(sraw.decode()).get("role") == "leader":
                            new_leader_id = fid
                            break
                    except OSError:
                        pass
                if new_leader_id:
                    break
                time.sleep(0.05)
            failover_s = round(time.monotonic() - t_kill, 3)
            check(new_leader_id in followers, f"no new Raft leader elected within {FAILOVER_BUDGET_S}s")
            check(failover_s < FAILOVER_BUDGET_S, f"failover took {failover_s}s >= {FAILOVER_BUDGET_S}s")
            remaining_follower = [fid for fid in followers if fid != new_leader_id][0]
            report["checks"]["sigkill_failover_s"] = failover_s
            report["checks"]["new_leader"] = new_leader_id

            # 9. Zero lost committed objects + clean post-failover writes + follower read.
            for resource_args in (
                ["get", "configmap", "ha-gate-cm"],
                ["get", "secret", SECRET_NAME],
                ["get", "widget", "alpha"],
            ):
                r = run_kubectl(kubectl_bin, kcs[new_leader_id], resource_args)
                check(r.returncode == 0, f"post-failover kubectl {' '.join(resource_args)} failed: {r.stderr}")

            post_cr = run_kubectl(
                kubectl_bin,
                kcs[new_leader_id],
                ["apply", "-f", "-"],
                stdin_text=WIDGET_CR_AFTER_YAML,
            )
            check(post_cr.returncode == 0, f"post-failover Widget apply failed: {post_cr.stderr}")

            follow_cr = run_kubectl(
                kubectl_bin,
                kcs[remaining_follower],
                ["get", "widget", "beta", "-o", "json"],
            )
            check(follow_cr.returncode == 0, f"post-failover follower read failed: {follow_cr.stderr}")
            check(json.loads(follow_cr.stdout)["spec"]["color"] == "amber", "post-failover follower widget mismatch")
            report["checks"]["post_failover_writes_and_reads"] = True

            # 10. Verify Lease takeover to new leader.
            takeover_deadline = time.monotonic() + 10.0
            cm_after = ""
            sched_after = ""
            while time.monotonic() < takeover_deadline:
                r1 = run_kubectl(kubectl_bin, kcs[new_leader_id], ["get", "lease", "-n", "kube-system", "kube-controller-manager", "-o", "json"])
                r2 = run_kubectl(kubectl_bin, kcs[new_leader_id], ["get", "lease", "-n", "kube-system", "kube-scheduler", "-o", "json"])
                if r1.returncode == 0 and r2.returncode == 0:
                    cm_after = json.loads(r1.stdout).get("spec", {}).get("holderIdentity", "")
                    sched_after = json.loads(r2.stdout).get("spec", {}).get("holderIdentity", "")
                    prefix = f"node-{new_leader_id}-"
                    if cm_after.startswith(prefix) and sched_after.startswith(prefix):
                        break
                time.sleep(0.1)
            check(cm_after.startswith(f"node-{new_leader_id}-"), f"cm Lease did not transition: {cm_after!r}")
            check(sched_after.startswith(f"node-{new_leader_id}-"), f"scheduler Lease did not transition: {sched_after!r}")
            report["checks"]["lease_holders_after"] = {"cm": cm_after, "scheduler": sched_after}

            # 11. `default/kubernetes` re-published for the SURVIVING leader (never
            #     the dead bootstrap endpoint), and the published endpoint serves
            #     authenticated HTTPS (in-cluster clients follow the takeover).
            want = (str(host_ip), api_ports[new_leader_id])
            wait_kubernetes_endpoints(api_ports[remaining_follower], ssl_ctx, want)
            ep_code, _, ep_body = https_request(want[1], "GET", "/readyz", ssl_ctx, timeout=5.0, host=want[0])
            check(ep_code == 200, f"HTTPS /readyz via published endpoint {want} failed: {ep_code} {ep_body!r}")
            svc_kc = root / "service-endpoint.kubeconfig"
            svc_kc.write_text(rewrite_kubeconfig_server(base_kc, f"https://{want[0]}:{want[1]}"))
            os.chmod(svc_kc, 0o600)
            via_ep = run_kubectl(kubectl_bin, svc_kc, ["get", "configmap", "ha-gate-cm", "-o", "json"])
            check(via_ep.returncode == 0, f"kubectl via published endpoint {want} failed: {via_ep.stderr}")
            report["checks"]["kubernetes_endpoints_after"] = f"{want[0]}:{want[1]}"
            checks_passed = True
        finally:
            # Unconditional teardown. The surviving voters are stopped with
            # SIGTERM (current leader first, while it still has quorum) and
            # their exit status is recorded for the verdict below.
            order = sorted(procs, key=lambda vid: 0 if vid == report["checks"].get("new_leader") else 1)
            for vid in order:
                shutdown_records[vid] = terminate_pgroup(procs[vid])
            report["shutdown"] = {str(k): v for k, v in sorted(shutdown_records.items())}
            for lf in log_files:
                try:
                    lf.close()
                except OSError:
                    pass

        # Verdict AFTER teardown: clean exit-0 SIGTERM shutdown of every survivor.
        failures = shutdown_failures(shutdown_records)
        check(checks_passed and len(shutdown_records) == len(VOTER_IDS) - 1, f"expected {len(VOTER_IDS) - 1} surviving voters at teardown, got {sorted(shutdown_records)}")
        check(not failures, "unclean voter shutdown: " + "; ".join(failures))
        # At rest after shutdown (including the SIGKILLed voter): same inspection.
        report["checks"]["kms_at_rest_final"] = {
            str(i): inspect_encrypted_store(data_dirs[i] / "ha", sentinels, SECRET_STORAGE_KEY)
            for i in VOTER_IDS
        }
        report["ok"] = True


def _spawn_self_test_child(code: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _wait_child_ready(proc: subprocess.Popen[bytes], marker: Path) -> None:
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and not marker.exists():
        check(proc.poll() is None, "self-test child exited early")
        time.sleep(0.02)
    check(marker.exists(), "self-test child never installed its SIGTERM handler")


def self_test_rkhs_decoder(tmp: Path, envelope_record: bytes, expect_fail: Any) -> None:
    """Astra R3 P1 (Rule 5): the gate's `RKHS` decoder accepts exactly what Raft's
    `ha::snapshot::decode_snapshot` accepts."""
    global _ZSTD_FORCE_CLI
    key = SECRET_STORAGE_KEY
    value = KMS_ENVELOPE_PREFIX + b"local-kms:" + os.urandom(48)
    rkck = encode_rkck_checkpoint(5, 42, [(b"/registry/configmaps/default/a", b"x"), (key, value)])
    z = zstd_compress(rkck)
    genuine = encode_rkhs_snapshot(rkck, 42, 5, z=z)
    check(decode_rkhs_snapshot(genuine) == rkck, "genuine RKHS snapshot must decode to its RKCK checkpoint")
    # Valid flags==1 (CHECKPOINT_FLAG_TTLS) inner checkpoint must also decode cleanly.
    rkck_ttl = encode_rkck_checkpoint(
        5,
        42,
        [(b"/registry/configmaps/default/a", b"x"), (b"/registry/events/default/e1", b"ev"), (key, value)],
        ttls=[(1, 60)],
    )
    genuine_ttl = encode_rkhs_snapshot(rkck_ttl, 42, 5)
    check(
        decode_rkhs_snapshot(genuine_ttl) == rkck_ttl,
        "genuine RKHS snapshot wrapping flags==1 TTL checkpoint must decode",
    )
    # Forged flags==1 inner checkpoint with missing TTL table must be rejected.
    rkck_flags1_missing_body = bytearray(rkck[:-4])
    rkck_flags1_missing_body[6:8] = (1).to_bytes(2, "little")
    rkck_flags1_missing = bytes(rkck_flags1_missing_body) + crc32c(bytes(rkck_flags1_missing_body)).to_bytes(
        4, "little"
    )
    hdr_end = len(genuine) - len(z)

    def reseal(blob: bytes, at: int, new: bytes) -> bytes:
        # Overwrites header bytes and re-computes the header CRC32C (so only the
        # targeted check can reject the result).
        body = bytearray(blob[: hdr_end - 4])
        body[at : at + len(new)] = new
        return bytes(body) + crc32c(bytes(body)).to_bytes(4, "little") + blob[hdr_end:]

    def flip(blob: bytes, at: int) -> bytes:
        return blob[:at] + bytes([blob[at] ^ 0x01]) + blob[at + 1 :]

    check(reseal(genuine, 0, b"") == genuine, "reseal helper must round-trip")
    forged = {
        # Astra's exact case: `RKHS` followed by a zstd frame holding only `RKCK`.
        "astra-rkhs-plus-zstd-rkck": SNAPSHOT_MAGIC + zstd_compress(INNER_CHECKPOINT_MAGIC),
        "header-crc-damaged": flip(genuine, hdr_end - 1),
        "header-field-damaged": flip(genuine, 12),
        "payload-crc-damaged": reseal(genuine, hdr_end - 8, (crc32c(z) ^ 1).to_bytes(4, "little")),
        "payload-byte-damaged": flip(genuine, len(genuine) - 1),
        "wrong-version": encode_rkhs_snapshot(rkck, 42, 5, version=2),
        "unknown-flag": reseal(genuine, 6, (0x10 | SNAPSHOT_FLAG_MIN_REPLAY | SNAPSHOT_FLAG_LINEAGE).to_bytes(2, "little")),
        "wrong-raw-len": encode_rkhs_snapshot(rkck, 42, 5, raw_len=len(rkck) + 1),
        "payload-truncated": genuine[:-1],
        "trailing-bytes": genuine + b"\x00",
        "zstd-trailing-garbage": encode_rkhs_snapshot(rkck, 42, 5, z=zstd_compress(rkck) + b"junk"),
        "truncated-inner-rkck": encode_rkhs_snapshot(rkck[:-9], 42, 5),
        "inner-rkck-crc-damaged": encode_rkhs_snapshot(flip(rkck, 20), 42, 5),
        "inner-rkck-only-magic": encode_rkhs_snapshot(INNER_CHECKPOINT_MAGIC, 42, 5),
        "inner-rkck-flags1-missing-ttl-table": encode_rkhs_snapshot(rkck_flags1_missing, 42, 5),
        "header-index-mismatch": encode_rkhs_snapshot(rkck, 43, 5),
        "header-term-mismatch": encode_rkhs_snapshot(rkck, 42, 6),
        # Astra R4 P1 (Rule 5): CRC-valid `RKHS` envelopes whose payload is a
        # NON-zstd stream of the genuine `RKCK` bytes (libzstd: "Unknown frame
        # descriptor"); the `zstd` CLI would otherwise auto-detect and decode them.
        "gzip-payload": encode_rkhs_snapshot(rkck, 42, 5, z=gzip.compress(rkck)),
        "xz-payload": encode_rkhs_snapshot(rkck, 42, 5, z=lzma.compress(rkck, format=lzma.FORMAT_XZ)),
        "lzma-alone-payload": encode_rkhs_snapshot(rkck, 42, 5, z=lzma.compress(rkck, format=lzma.FORMAT_ALONE)),
        "zstd-plus-gzip-tail": encode_rkhs_snapshot(rkck, 42, 5, z=z + gzip.compress(b"")),
    }
    check(gzip.decompress(forged["gzip-payload"][hdr_end:]) == rkck, "gzip fixture must wrap the genuine RKCK bytes")

    def expect_undecodable() -> None:
        for label, blob in forged.items():
            try:
                decode_rkhs_snapshot(blob)
            except GateError:
                pass
            else:
                raise GateError(f"forged RKHS snapshot unexpectedly decoded ({'cli' if _ZSTD_FORCE_CLI else 'lib'}): {label}")

    expect_undecodable()
    # Frame walker: exact length of genuine frames; non-zstd / truncated rejected.
    check(zstd_frame_len(z) == len(z), "zstd_frame_len must span exactly one genuine frame")
    check(zstd_frame_len(z + b"junk") == len(z), "zstd_frame_len must stop at the frame end")
    for label, blob in (("gzip", gzip.compress(rkck)), ("empty", b""), ("magic-only", ZSTD_FRAME_MAGIC), ("truncated", z[:-1])):
        try:
            zstd_frame_len(blob)
        except GateError:
            continue
        raise GateError(f"zstd_frame_len accepted a non-zstd / truncated input: {label}")
    # The `zstd` CLI fallback path itself (forced even though a library decoder
    # is importable here): genuine frames decode; every forgery above fails.
    if shutil.which("zstd") is not None:
        _ZSTD_FORCE_CLI = True
        try:
            check(decode_rkhs_snapshot(genuine) == rkck, "CLI fallback must decode a genuine RKHS snapshot")
            check(zstd_decompress(z + b"junk") == rkck, "CLI fallback must ignore trailing bytes when not exact")
            expect_undecodable()
            try:
                zstd_decompress(gzip.compress(rkck))
            except GateError as e:
                check("not a zstd frame" in str(e), f"CLI fallback rejected gzip for the wrong reason: {e}")
            else:
                raise GateError("CLI fallback decoded a gzip stream")
        finally:
            _ZSTD_FORCE_CLI = False
    for label in (
        "astra-rkhs-plus-zstd-rkck", "header-crc-damaged", "payload-crc-damaged", "truncated-inner-rkck", "gzip-payload", "xz-payload",
    ):
        bad = tmp / f"forged-{label}"
        (bad / "wal").mkdir(parents=True)
        (bad / "checkpoints").mkdir()
        (bad / "wal" / "seg-0000.wal").write_bytes(envelope_record)
        (bad / "checkpoints" / f"{CHECKPOINT_NAME_PREFIX}{42:020}{CHECKPOINT_SUFFIX}").write_bytes(forged[label])
        expect_fail(bad, f"forged published checkpoint ({label})")


def self_test_store_inspection(tmp: Path) -> None:
    sentinel = b"rk-self-test-sentinel-123"
    sentinels = [sentinel, base64.b64encode(sentinel)]
    key = SECRET_STORAGE_KEY

    def expect_fail(store: Path, why: str) -> None:
        try:
            inspect_encrypted_store(store, sentinels, key)
        except GateError:
            return
        raise GateError(f"store inspection unexpectedly PASSED: {why}")

    def checkpoint(value: bytes, index: int = 42) -> bytes:
        # Genuine `RKHS` envelope around zstd(`RKCK` holding `key` -> `value`),
        # applied at `index`: Raft only loads it as `published(index)`.
        return encode_rkhs_snapshot(encode_rkck_checkpoint(5, index, [(key, value)]), index, 5)

    def sidecar(magic: bytes = HARD_STATE_MAGIC) -> bytes:
        body = magic + os.urandom(40)
        return body + crc32c(body).to_bytes(4, "little")

    def mark_slot(generation: int, version: int = MARK_SLOT_VERSION) -> bytes:
        body = MARK_SLOT_MAGIC + version.to_bytes(2, "little")
        body += b"".join(v.to_bytes(8, "little") for v in (generation, 1, 7, 0))
        return (body + crc32c(body).to_bytes(4, "little")).ljust(MARK_SLOT_LEN, b"\x00")

    def mark_file(first: bytes, second: bytes) -> bytes:
        return first + second

    def published(index: int) -> str:
        return f"{CHECKPOINT_NAME_PREFIX}{index:020}{CHECKPOINT_SUFFIX}"

    envelope_value = KMS_ENVELOPE_PREFIX + b"local-kms:" + os.urandom(48)
    envelope_record = b"\x0a" + key + b"\x12\x40" + envelope_value

    # (a) Missing store dir / missing or empty WAL -> FAIL.
    expect_fail(tmp / "absent", "missing store dir")
    empty = tmp / "empty"
    (empty / "wal").mkdir(parents=True)
    expect_fail(empty, "no WAL segments")

    # (b) zstd-compressed checkpoint containing the plaintext sentinel -> FAIL
    #     (raw byte scanning alone would miss it).
    leaky = tmp / "leaky"
    (leaky / "wal").mkdir(parents=True)
    (leaky / "checkpoints").mkdir()
    (leaky / "wal" / "seg-0000.wal").write_bytes(envelope_record)
    leaky_ckpt = checkpoint(sentinel + b"-plaintext-secret")
    check(sentinel not in leaky_ckpt, "self-test fixture must hide the sentinel behind zstd")
    (leaky / "checkpoints" / published(42)).write_bytes(leaky_ckpt)
    expect_fail(leaky, "compressed checkpoint with plaintext sentinel")

    # Undecodable compressed checkpoint -> FAIL closed.
    broken = tmp / "broken"
    (broken / "wal").mkdir(parents=True)
    (broken / "checkpoints").mkdir()
    (broken / "wal" / "seg-0000.wal").write_bytes(envelope_record)
    (broken / "checkpoints" / published(1)).write_bytes(SNAPSHOT_MAGIC + b"\x01\x00" + ZSTD_FRAME_MAGIC + b"garbage")
    expect_fail(broken, "undecodable checkpoint")

    # Plaintext sentinel in a raw WAL segment -> FAIL.
    raw_leak = tmp / "raw-leak"
    (raw_leak / "wal").mkdir(parents=True)
    (raw_leak / "wal" / "seg-0000.wal").write_bytes(envelope_record + b"..." + sentinel)
    expect_fail(raw_leak, "plaintext in WAL")

    # No KMS envelope for the Secret key anywhere -> FAIL (positive check).
    no_env = tmp / "no-envelope"
    (no_env / "wal").mkdir(parents=True)
    (no_env / "wal" / "seg-0000.wal").write_bytes(b"\x0a" + key + b"\x12\x10" + os.urandom(16))
    expect_fail(no_env, "missing KMS envelope")

    # CRC32C known-answer test (RFC 3720 / iSCSI check value).
    check(crc32c(b"123456789") == 0xE3069283, "crc32c known-answer mismatch")
    check(parse_checkpoint_name(published(1)) == (1, False), "canonical name not parsed")
    check(parse_checkpoint_name(published(HARD_STATE_INDEX)) == (HARD_STATE_INDEX, False), "sidecar name not parsed")
    check(parse_checkpoint_name("checkpoint-1.chk") is None, "short index accepted")

    # Astra R2 P1 (Rule 5): a canonical PUBLISHED checkpoint truncated to `RK`,
    # next to a valid WAL envelope -> FAIL (never skipped by a magic sniff).
    truncated = tmp / "truncated-rk"
    (truncated / "wal").mkdir(parents=True)
    (truncated / "checkpoints").mkdir()
    (truncated / "wal" / "seg-0000.wal").write_bytes(envelope_record)
    (truncated / "checkpoints" / "checkpoint-00000000000000000001.chk").write_bytes(b"RK")
    expect_fail(truncated, "published checkpoint truncated to b'RK'")

    # Every other unreadable published checkpoint shape -> FAIL.
    for label, blob in (
        ("empty", b""),
        ("garbage", os.urandom(64)),
        ("bare-zstd-frame", zstd_compress(INNER_CHECKPOINT_MAGIC + envelope_record)),
        ("corrupt-zstd", SNAPSHOT_MAGIC + b"\x01\x00\x04\x00" + ZSTD_FRAME_MAGIC + os.urandom(32)),
        ("truncated-zstd", checkpoint(envelope_record + os.urandom(4096))[:-16]),
        ("non-rkck-payload", SNAPSHOT_MAGIC + b"\x01\x00\x04\x00" + os.urandom(48) + zstd_compress(envelope_record)),
    ):
        bad = tmp / f"bad-ckpt-{label}"
        (bad / "wal").mkdir(parents=True)
        (bad / "checkpoints").mkdir()
        (bad / "wal" / "seg-0000.wal").write_bytes(envelope_record)
        (bad / "checkpoints" / published(42)).write_bytes(blob)
        expect_fail(bad, f"unreadable published checkpoint ({label})")

    # Non-canonical checkpoint names never slip past the scan -> FAIL.
    for odd in ("checkpoint-1.chk", "snapshot.chk", "checkpoint-00000000000000000001.chk~"):
        oddly = tmp / f"odd-{odd}"
        (oddly / "wal").mkdir(parents=True)
        (oddly / "checkpoints").mkdir()
        (oddly / "wal" / "seg-0000.wal").write_bytes(envelope_record)
        (oddly / "checkpoints" / odd).write_bytes(checkpoint(envelope_record))
        expect_fail(oddly, f"non-canonical checkpoint name {odd}")

    # The reserved hard-state sidecar index is an `"HL"` sidecar: a valid one is
    # accepted (not decoded as a snapshot); a corrupt one -> FAIL.
    side_ok = tmp / "sidecar-ok"
    (side_ok / "wal").mkdir(parents=True)
    (side_ok / "checkpoints").mkdir()
    (side_ok / "wal" / "seg-0000.wal").write_bytes(envelope_record)
    (side_ok / "checkpoints" / published(HARD_STATE_INDEX)).write_bytes(sidecar())
    side_summary = inspect_encrypted_store(side_ok, sentinels, key)
    check(side_summary["hard_state_sidecars"] == 1, f"sidecar not verified: {side_summary}")
    check(side_summary["checkpoints_decoded"] == 0, f"sidecar decoded as a snapshot: {side_summary}")
    for label, blob in (("truncated", sidecar()[:-1]), ("bad-crc", sidecar()[:-4] + b"\x00\x00\x00\x00"), ("rk", b"RK")):
        side_bad = tmp / f"sidecar-{label}"
        (side_bad / "wal").mkdir(parents=True)
        (side_bad / "checkpoints").mkdir()
        (side_bad / "wal" / "seg-0000.wal").write_bytes(envelope_record)
        (side_bad / "checkpoints" / published(HARD_STATE_INDEX)).write_bytes(blob)
        expect_fail(side_bad, f"corrupt hard-state sidecar ({label})")

    # Design C: an `"HK"` sidecar needs `hard-state.marks` with a valid slot,
    # exactly as Raft refuses to start without it; one torn slot is a crash shape.
    zero = bytes(MARK_SLOT_LEN)
    torn = mark_slot(4)[:20].ljust(MARK_SLOT_LEN, b"\x00")
    hk_cases: list[tuple[str, bytes | None, bool]] = [
        ("ok", mark_file(mark_slot(2), mark_slot(3)), True),
        ("one-torn", mark_file(torn, mark_slot(3)), True),
        ("first-only", mark_file(zero, mark_slot(1)), True),
        ("missing", None, False),
        ("zeroed", mark_file(zero, zero), False),
        ("both-torn", mark_file(torn, torn), False),
        ("short", mark_file(mark_slot(2), mark_slot(3))[:MARK_SLOT_LEN], False),
        ("unknown-version", mark_file(mark_slot(2, version=2), mark_slot(3)), False),
        ("wrong-parity", mark_file(mark_slot(3), mark_slot(2)), False),
    ]
    for label, marks, ok in hk_cases:
        hk = tmp / f"hk-{label}"
        (hk / "wal").mkdir(parents=True)
        (hk / "checkpoints").mkdir()
        (hk / "wal" / "seg-0000.wal").write_bytes(envelope_record)
        (hk / "checkpoints" / published(HARD_STATE_INDEX)).write_bytes(sidecar(HARD_STATE_MAGIC_MARKS))
        if marks is not None:
            (hk / "checkpoints" / MARK_FILE_NAME).write_bytes(marks)
        if ok:
            hk_summary = inspect_encrypted_store(hk, sentinels, key)
            check(hk_summary["hk_sidecars"] == 1 and hk_summary["hard_state_mark_files"] == 1, f"HK store ({label}): {hk_summary}")
        else:
            expect_fail(hk, f"HK store with a bad mark file ({label})")

    self_test_rkhs_decoder(tmp, envelope_record, expect_fail)

    # Astra R4 P1 (Rule 5): a snapshot applied at 42 but filed as
    # `checkpoint-<1>.chk` is refused by Raft (`snapshot stored under another
    # index`), so it is never encryption evidence -> FAIL, with or without a
    # WAL envelope next to it.
    misfiled_ckpt = checkpoint(envelope_value, 42)
    try:
        decode_published_checkpoint(Path(published(1)), misfiled_ckpt, 1)
    except GateError as e:
        check("stored under index 1" in str(e), f"misfiled snapshot rejected for the wrong reason: {e}")
    else:
        raise GateError("misfiled snapshot (applied 42, named 1) unexpectedly decoded")
    check(decode_published_checkpoint(Path(published(42)), misfiled_ckpt, 42) != b"", "correctly filed snapshot must decode")
    for label, wal_bytes in (("no-wal-envelope", b"unrelated-wal-bytes" + os.urandom(64)), ("wal-envelope", envelope_record)):
        misfiled = tmp / f"misfiled-{label}"
        (misfiled / "wal").mkdir(parents=True)
        (misfiled / "checkpoints").mkdir()
        (misfiled / "wal" / "seg-0000.wal").write_bytes(wal_bytes)
        (misfiled / "checkpoints" / published(1)).write_bytes(misfiled_ckpt)
        expect_fail(misfiled, f"snapshot applied at 42 filed under index 1 ({label})")

    # A non-canonically named compressed blob is scanned for plaintext but is
    # never envelope evidence (Raft never loads it) -> FAIL without a WAL envelope.
    stray = tmp / "stray-blob"
    (stray / "wal").mkdir(parents=True)
    (stray / "wal" / "seg-0000.wal").write_bytes(b"unrelated-wal-bytes" + os.urandom(64))
    (stray / "stray.bin").write_bytes(checkpoint(envelope_value))
    expect_fail(stray, "envelope only in a non-canonical blob")

    # Valid index-42 checkpoints placed outside `checkpoints/` (directly under
    # `ha/`, in a nested subdirectory, or inside `ha/wal/`) are never loaded by
    # Raft -> FAIL without a WAL envelope, and still fail if they hide plaintext.
    for label, rel_parent in (
        ("root", Path(".")),
        ("nested", Path("checkpoints") / "nested"),
        ("wal", Path("wal")),
    ):
        misplaced = tmp / f"misplaced-{label}"
        (misplaced / "wal").mkdir(parents=True)
        (misplaced / "checkpoints").mkdir(exist_ok=True)
        (misplaced / "wal" / "seg-0000.wal").write_bytes(b"unrelated-wal-bytes" + os.urandom(64))
        dest_dir = misplaced / rel_parent
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / published(42)).write_bytes(checkpoint(envelope_value, 42))
        expect_fail(misplaced, f"valid checkpoint misplaced under {rel_parent}")

    # Non-canonical files directly under `ha/wal/` are ignored by `rk-wal`
    # (`parse_segment_name` only recognizes `seg-NNNN.wal`) -> never counted as
    # WAL segments and never envelope evidence.
    for bad_wal in ("seg-0", "seg-0000.wal.tmp", "seg-00000.wal", "stray.wal"):
        non_wal = tmp / f"non-wal-{bad_wal}"
        (non_wal / "wal").mkdir(parents=True)
        (non_wal / "wal" / "seg-0000.wal").write_bytes(b"unrelated-wal-bytes" + os.urandom(64))
        (non_wal / "wal" / bad_wal).write_bytes(envelope_record)
        expect_fail(non_wal, f"envelope only in non-canonical WAL file {bad_wal}")
        no_canon = tmp / f"no-canon-wal-{bad_wal}"
        (no_canon / "wal").mkdir(parents=True)
        (no_canon / "checkpoints").mkdir()
        (no_canon / "wal" / bad_wal).write_bytes(envelope_record)
        (no_canon / "checkpoints" / published(42)).write_bytes(checkpoint(envelope_value, 42))
        expect_fail(no_canon, f"only non-canonical WAL file {bad_wal} present")

    misplaced_leaky = tmp / "misplaced-leaky"
    (misplaced_leaky / "wal").mkdir(parents=True)
    (misplaced_leaky / "checkpoints").mkdir()
    (misplaced_leaky / "wal" / "seg-0000.wal").write_bytes(envelope_record)
    (misplaced_leaky / published(42)).write_bytes(checkpoint(b"leaked-" + sentinels[0], 42))
    expect_fail(misplaced_leaky, "misplaced checkpoint hiding compressed plaintext")

    # (c) zstd-compressed checkpoint holding ONLY the KMS envelope, filed under
    #     its own applied index -> PASS.
    good = tmp / "good"
    (good / "wal").mkdir(parents=True)
    (good / "checkpoints").mkdir()
    (good / "wal" / "seg-0000.wal").write_bytes(b"unrelated-wal-bytes" + os.urandom(64))
    (good / "checkpoints" / published(42)).write_bytes(checkpoint(envelope_value, 42))
    (good / "checkpoints" / published(HARD_STATE_INDEX)).write_bytes(sidecar())
    (good / "checkpoints" / "checkpoint-00000000000000000002.tmp").write_bytes(b"RK")
    summary = inspect_encrypted_store(good, sentinels, key)
    check(summary["checkpoints_decoded"] == 1, f"checkpoint not decoded: {summary}")
    check(any(e.startswith("decoded-checkpoint:") for e in summary["envelope_found_in"]), f"envelope not found in decoded checkpoint: {summary}")

    # Envelope in a WAL segment -> PASS.
    wal_only = tmp / "wal-only"
    (wal_only / "wal").mkdir(parents=True)
    (wal_only / "wal" / "seg-0000.wal").write_bytes(envelope_record)
    check(inspect_encrypted_store(wal_only, sentinels, key)["wal_segments"] == 1, "WAL segment not counted")


def self_test_shutdown_verdict(tmp: Path) -> None:
    ready = tmp / "ready-clean"
    clean = _spawn_self_test_child(
        "import pathlib, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
        f"pathlib.Path({str(ready)!r}).touch()\n"
        "time.sleep(60)\n"
    )
    _wait_child_ready(clean, ready)
    rec_clean = terminate_pgroup(clean, grace=10.0)
    check(rec_clean["exit_code"] == 0 and not rec_clean["sigkill_escalation"], f"clean child: {rec_clean}")
    check(shutdown_failures({1: rec_clean}) == [], f"clean exit-0 shutdown must PASS: {rec_clean}")

    ready_hang = tmp / "ready-hang"
    hung = _spawn_self_test_child(
        "import pathlib, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"pathlib.Path({str(ready_hang)!r}).touch()\n"
        "time.sleep(60)\n"
    )
    _wait_child_ready(hung, ready_hang)
    rec_hung = terminate_pgroup(hung, grace=0.5)
    check(rec_hung["sigkill_escalation"] and rec_hung["sigterm_timed_out"], f"hung child: {rec_hung}")
    check(bool(shutdown_failures({2: rec_hung})), f"SIGKILL-escalated shutdown must FAIL: {rec_hung}")

    ready_bad = tmp / "ready-bad"
    bad = _spawn_self_test_child(
        "import pathlib, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, lambda *_: sys.exit(3))\n"
        f"pathlib.Path({str(ready_bad)!r}).touch()\n"
        "time.sleep(60)\n"
    )
    _wait_child_ready(bad, ready_bad)
    rec_bad = terminate_pgroup(bad, grace=10.0)
    check(rec_bad["exit_code"] == 3 and not rec_bad["sigkill_escalation"], f"non-zero child: {rec_bad}")
    check(bool(shutdown_failures({3: rec_bad})), f"non-zero exit must FAIL: {rec_bad}")

    crashed = _spawn_self_test_child("import sys; sys.exit(7)")
    crashed.wait(timeout=10.0)
    rec_crashed = terminate_pgroup(crashed, grace=1.0)
    check(rec_crashed["already_exited"], f"crashed child: {rec_crashed}")
    check(bool(shutdown_failures({4: rec_crashed})), f"crashed voter must FAIL: {rec_crashed}")
    check(bool(shutdown_failures({1: rec_clean, 2: rec_hung})), "one bad voter must fail the verdict")


def run_self_test() -> None:
    """Pure-Python self-test safe under `PYTHONOPTIMIZE=2` (no server binary or network)."""
    # 1. `check()` must still raise even under -O / -OO.
    raised = False
    try:
        check(False, "expected failure")
    except GateError:
        raised = True
    check(raised, "check(False) did not raise GateError")

    # 2. Kubeconfig server URL rewriting.
    sample = "apiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:6443\n"
    rewritten = rewrite_kubeconfig_server(sample, "https://127.0.0.1:19443")
    check("    server: https://127.0.0.1:19443\n" in rewritten, f"bad rewrite: {rewritten!r}")
    check("6443" not in rewritten, f"old port left behind: {rewritten!r}")

    with tempfile.TemporaryDirectory(prefix="rk-server-ha-selftest-") as tmp:
        # 3. Fail-closed encryption-at-rest inspection (missing dir, compressed
        #    checkpoint leaks, positive KMS envelope).
        self_test_store_inspection(Path(tmp) / "store")
        # 4. Teardown verdict: clean exit 0 PASSES; hung / SIGKILL-escalated,
        #    non-zero, or crashed voters FAIL.
        self_test_shutdown_verdict(Path(tmp))

    # 5. `default/kubernetes` endpoint extraction.
    ep_pairs, es_pairs = published_kubernetes_endpoints(
        {"subsets": [{"addresses": [{"ip": "192.0.2.7"}], "ports": [{"name": "https", "port": 7443}]}]},
        {"endpoints": [{"addresses": ["192.0.2.7"]}], "ports": [{"port": 7443}]},
    )
    check(ep_pairs == {("192.0.2.7", 7443)} and es_pairs == {("192.0.2.7", 7443)}, f"bad endpoint parse: {ep_pairs} {es_pairs}")
    check(published_kubernetes_endpoints({}, {}) == (set(), set()), "empty endpoints must parse as empty")

    # 6. Pinned kubectl v1.37.3 manifest presence via skewharness.
    versions = skew_install.load_versions()
    v137 = versions["kubectl"][KUBECTL_SLOT]["version"]
    check(v137 == "v1.37.3", f"expected pinned kubectl v1.37.3, got {v137!r}")
    print("tools/server-ha self-test: OK (PYTHONOPTIMIZE-safe, fail-closed at-rest scan, SIGTERM verdict, pinned kubectl v1.37.3)")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="3-voter HA RustKube control-plane release gate")
    p.add_argument("--bin-dir", help="Directory containing rustkube-server-single")
    p.add_argument("--report-out", help="Write JSON report to this path")
    p.add_argument("--no-download", action="store_true", help="Fail if pinned kubectl is not cached")
    p.add_argument("--self-test", action="store_true", help="Run pure-Python self-test and exit")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    def _on_signal(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    args = parse_args(argv)
    if args.self_test:
        run_self_test()
        return 0
    report = new_report()
    rc = 0
    try:
        run_live_gate(args, report)
    except GateError as e:
        report["ok"] = False
        report["error"] = str(e)
        rc = 1
    if not report.get("ok"):
        rc = 1
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.report_out:
        Path(args.report_out).write_text(text + "\n")
    print(text)
    return rc


if __name__ == "__main__":
    sys.exit(main())
