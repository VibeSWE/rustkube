#!/usr/bin/env python3
"""Unit + fake-server end-to-end tests for tools/crash-powerloss (no live hosts, no Rust builds).

Run (all three must pass):
  python3     -m unittest discover -s tools/crash-powerloss -p 'test_unit.py' -v
  python3 -O  -m unittest discover -s tools/crash-powerloss -p 'test_unit.py' -v
  python3 -OO -m unittest discover -s tools/crash-powerloss -p 'test_unit.py' -v

`CRASH_POWERLOSS_HARNESS=<path>` points the tests (and the fake server) at a
mutant harness; `mutation_check.py` uses it to prove the checks have teeth.
"""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import random
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Iterator
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
HARNESS_PATH = pathlib.Path(os.environ.get("CRASH_POWERLOSS_HARNESS", HERE / "test_crash_powerloss.py"))
FAKE_SERVER = HERE / "fake_server.py"
RUN_SH = HERE / "run.sh"


def _load(path: pathlib.Path) -> Any:
    spec = importlib.util.spec_from_file_location("crash_powerloss_harness_under_test", path)
    if spec is None or spec.loader is None:
        raise ImportError(path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load(HARNESS_PATH)

FAST = [
    "--kill-cycles", "2",
    "--writers-per-kind", "1",
    "--keys-per-writer", "2",
    "--min-acks-per-cycle", "8",
    "--dwell-min", "0.05",
    "--dwell-max", "0.1",
    "--sequential-writes", "8",
    "--ready-timeout", "60",
    "--midfile-ready-timeout", "30",
    "--shutdown-timeout", "10",
    "--cycle-ack-timeout", "60",
]


def pids_mentioning(text: str) -> list[int]:
    out = []
    for e in os.listdir("/proc"):
        if not e.isdigit() or int(e) == os.getpid():
            continue
        try:
            cmd = pathlib.Path(f"/proc/{e}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
        except OSError:
            continue
        if text in cmd:
            out.append(int(e))
    return out


class FakeEnv:
    """A temp bin dir whose `rustkube-server-single` execs the fake, plus a work dir."""

    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.bin_dir = root / "bin"
        self.work_dir = root / "work"
        self.argv_log = root / "argv.jsonl"
        self.report = root / "report.json"
        root.mkdir(exist_ok=True, mode=0o700)
        self.bin_dir.mkdir()
        # R3 P1-4: the harness refuses group/world-writable non-sticky work-dir components.
        self.work_dir.mkdir(mode=0o700)
        shim = self.bin_dir / h.SERVER_BIN
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_SERVER}" "$@"\n')
        shim.chmod(0o755)

    def run(
        self,
        extra: list[str],
        faults: dict[str, Any] | None = None,
        fs: str = "ext4",
        stderr: Any = None,
        runtime_dir: pathlib.Path | None = None,
    ) -> tuple[int, dict[str, Any]]:
        env = {
            "FAKE_RK_FAULTS": json.dumps(faults or {}),
            "FAKE_RK_ARGV_LOG": str(self.argv_log),
            "CRASH_POWERLOSS_HARNESS": str(HARNESS_PATH),
        }
        if runtime_dir is not None:
            env["FAKE_RK_RUNTIME_DIR"] = str(runtime_dir)
        argv = ["--bin-dir", str(self.bin_dir), "--work-dir", str(self.work_dir), "--report-out", str(self.report), *FAST, *extra]
        with open(os.devnull, "w") as devnull, mock.patch.dict(os.environ, env), contextlib.redirect_stderr(stderr or devnull):
            return h.run(argv, fs_type_of=lambda _p: fs)

    def argvs(self) -> list[list[str]]:
        if not self.argv_log.exists():
            return []
        return [json.loads(x) for x in self.argv_log.read_text().splitlines()]

    def leftovers(self) -> list[int]:
        return sorted(set(h.processes_holding(self.root)) | set(pids_mentioning(str(self.root))))


@contextlib.contextmanager
def fake_env() -> Iterator[FakeEnv]:
    tmp = tempfile.mkdtemp(prefix="rk-cpl-unit-")
    env = FakeEnv(pathlib.Path(tmp))
    try:
        yield env
    finally:
        h.kill_pids(env.leftovers())
        shutil.rmtree(tmp, ignore_errors=True)


def write_wal(wal_dir: pathlib.Path, segments: list[list[int]], seg_len: int = 64 * 1024) -> None:
    """Synthesize a chain: segments[i] = list of record counts per frame."""
    wal_dir.mkdir(parents=True, exist_ok=True)
    seq, idx = 1, 1
    for slot, frames in enumerate(segments):
        epoch = slot + 1
        path = wal_dir / f"seg-{slot:04d}.wal"
        with open(path, "wb") as fh:
            fh.truncate(seg_len)
            fh.write(h.encode_segment_header(epoch, slot, seq, idx, seg_len))
            off = h.BLOCK
            for n in frames:
                recs = [(h.REC_ENTRY, f"rec-{idx + i}".encode() * 10) for i in range(n)]
                fr = h.encode_frame(epoch, seq, idx, recs)
                fh.seek(off)
                fh.write(fr)
                off += len(fr)
                seq += 1
                idx += n


# ---------------------------------------------------------------------------
# Codec
# ---------------------------------------------------------------------------


class TestCodec(unittest.TestCase):
    def test_crc32c_known_vectors(self) -> None:
        self.assertEqual(h.crc32c(b"123456789"), 0xE3069283)
        self.assertEqual(h.crc32c(b""), 0)
        self.assertEqual(h.crc32c(b"6789", h.crc32c(b"12345")), 0xE3069283)

    def test_frame_matches_rust_golden_bytes_v2(self) -> None:
        # crates/rk-wal/src/tests.rs::golden_bytes_v2
        fr = h.encode_frame(7, 42, 1000, [(h.REC_ENTRY, b"hello"), (h.REC_HARDSTATE, bytes([1, 2, 3]))])
        self.assertEqual(len(fr), h.BLOCK)
        self.assertEqual(
            fr[: h.FRAME_HEADER_LEN + 16].hex(),
            "524b57460200300007000000000000002a00000000000000e80300000000000010000000020000000010000058e131050500000168656c6c6f03000002010203",
        )
        self.assertFalse(any(fr[h.FRAME_HEADER_LEN + 16 :]))

    def test_segment_header_matches_rust_golden_bytes_v2(self) -> None:
        blk = h.encode_segment_header(7, 3, 40, 990, 65536)
        self.assertEqual(
            blk[:52].hex(),
            "524b575302003400070000000000000003000000000000002800000000000000de03000000000000000001000000000053b11c79",
        )
        self.assertEqual(len(blk), h.BLOCK)
        self.assertEqual(h.decode_segment_header(blk), h.SegmentHeader(7, 3, 40, 990, 65536))

    def test_decode_frame_validation_order(self) -> None:
        fr = h.encode_frame(3, 5, 77, [(h.REC_ENTRY, b"a"), (h.REC_CHECKPOINT, b"x" * 5000)])
        self.assertEqual(len(fr), 2 * h.BLOCK)
        info, why = h.decode_frame(fr, 3, 5, 77)
        self.assertEqual((why, info.record_count, info.frame_len), ("ok", 2, 2 * h.BLOCK))
        self.assertEqual(h.decode_frame(fr, 4, 5, 77)[1], "stale-epoch")
        self.assertEqual(h.decode_frame(fr, 3, 6, 77)[1], "seq-mismatch")
        self.assertEqual(h.decode_frame(fr, 3, 5, 78)[1], "index-mismatch")
        torn = fr[: h.BLOCK] + bytes(h.BLOCK)
        self.assertEqual(h.decode_frame(torn, 3, 5, 77)[1], "bad-crc")
        self.assertEqual(h.decode_frame(bytes(h.BLOCK), 3, 5, 77)[1], "clean-end")
        self.assertEqual(h.decode_frame(b"XXXX" + bytes(60), 3, 5, 77)[1], "bad-magic")
        self.assertEqual(h.decode_frame(fr[: h.BLOCK], 3, 5, 77)[1], "truncated")

    def test_corrupt_segment_header_rejected(self) -> None:
        blk = bytearray(h.encode_segment_header(1, 0, 1, 1, 65536))
        blk[20] ^= 1
        self.assertIsNone(h.decode_segment_header(bytes(blk)))
        self.assertIsNone(h.decode_segment_header(h.encode_segment_header(0, 0, 1, 1, 65536)))

    def test_records_roundtrip_and_malformed(self) -> None:
        payload = h.encode_records([(h.REC_ENTRY, b"ab"), (h.REC_HARDSTATE, b"")])
        self.assertEqual(h.count_records(payload), 2)
        self.assertEqual(h.iter_records(payload), [(h.REC_ENTRY, b"ab"), (h.REC_HARDSTATE, b"")])
        self.assertIsNone(h.count_records(payload[:-1] + b"\x00\x00"))
        self.assertIsNone(h.count_records(bytes([5, 0, 0, 9])))
        with self.assertRaises(ValueError):
            h.encode_records([(9, b"")])


# ---------------------------------------------------------------------------
# WAL scan + crash-point injection
# ---------------------------------------------------------------------------


class TestWalInjection(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-wal-"))
        self.wal = self.tmp / "wal"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_scan_chain(self) -> None:
        write_wal(self.wal, [[1, 2, 1], [3, 1]])
        v = h.scan_wal_dir(self.wal)
        self.assertEqual([len(s.frames) for s in v["segments"]], [3, 2])
        self.assertEqual(v["chain_breaks"], [])
        self.assertEqual(h.wal_summary(self.wal)["last_index"], 8)
        self.assertEqual(v["segments"][-1].stop_reason, "clean-end")

    def test_unused_and_corrupt_headers(self) -> None:
        write_wal(self.wal, [[1]])
        with open(self.wal / "seg-0001.wal", "wb") as fh:
            fh.truncate(64 * 1024)
        with open(self.wal / "seg-0002.wal", "wb") as fh:
            fh.write(b"\x01" * h.BLOCK)
        v = h.scan_wal_dir(self.wal)
        self.assertEqual(len(v["segments"]), 1)
        self.assertEqual(v["corrupt_headers"], ["seg-0002.wal"])

    def test_torn_tail_is_partial_valid_header_frame_and_detected(self) -> None:
        write_wal(self.wal, [[1, 1], [2, 1]])
        seg = self.wal / "seg-0001.wal"
        size, before = seg.stat().st_size, h.scan_segment(seg)
        inj = h.inject_torn_tail(self.wal)
        self.assertEqual((inj["segment"], inj["offset"], inj["written_bytes"], inj["frame_len"]), ("seg-0001.wal", before.end_offset, h.BLOCK, 2 * h.BLOCK))
        self.assertEqual(seg.stat().st_size, size)
        after = h.scan_segment(seg)
        self.assertEqual((after.end_offset, after.stop_reason, len(after.frames)), (before.end_offset, "bad-crc", 2))
        raw = seg.read_bytes()[inj["offset"] : inj["offset"] + 2 * h.BLOCK]
        self.assertEqual(raw[:4], h.FRAME_MAGIC)
        self.assertFalse(any(raw[h.BLOCK :]), "second block must stay unwritten (torn)")
        v = h.scan_wal_dir(self.wal)
        self.assertEqual(v["chain_breaks"], [], "a torn tail is not a chain break")
        self.assertEqual(h.wal_summary(self.wal)["last_index"], 5)

    def test_torn_tail_without_room_refused(self) -> None:
        write_wal(self.wal, [[1] * 15], seg_len=17 * h.BLOCK)
        with self.assertRaises(h.VerificationError):
            h.inject_torn_tail(self.wal)

    def test_torn_tail_needs_a_segment(self) -> None:
        self.wal.mkdir()
        with self.assertRaises(h.VerificationError):
            h.inject_torn_tail(self.wal)

    def test_midfile_older_segment_breaks_chain(self) -> None:
        write_wal(self.wal, [[1, 1, 1, 1], [1, 1]])
        inj = h.inject_midfile_corruption(self.wal, "older-segment")
        self.assertEqual((inj["target"], inj["segment"]), ("older-segment", "seg-0000.wal"))
        self.assertGreater(inj["later_segments"], 0)
        v = h.scan_wal_dir(self.wal)
        self.assertEqual(len(v["chain_breaks"]), 1, v["chain_breaks"])
        self.assertEqual(v["segments"][0].stop_reason, "bad-crc")
        self.assertEqual(h.file_sha256(self.wal / "seg-0000.wal"), inj["segment_sha256_after_injection"])

    def test_midfile_active_segment_fallback_has_later_frames(self) -> None:
        write_wal(self.wal, [[1, 1, 1]])
        inj = h.inject_midfile_corruption(self.wal, "older-segment")
        self.assertEqual(inj["target"], "active-segment")
        self.assertGreaterEqual(inj["later_frames_in_segment"], 1)
        s = h.scan_segment(self.wal / "seg-0000.wal")
        self.assertEqual(s.end_offset, inj["frame_offset"])

    def test_midfile_needs_a_following_frame_and_intact_chain(self) -> None:
        write_wal(self.wal, [[1]])
        with self.assertRaises(h.VerificationError):
            h.inject_midfile_corruption(self.wal)
        shutil.rmtree(self.wal)
        write_wal(self.wal, [[1, 1], [1]])
        h.inject_midfile_corruption(self.wal)
        with self.assertRaises(h.VerificationError):
            h.inject_midfile_corruption(self.wal)

    def test_wal_symlinks_rejected(self) -> None:
        """P1-12: WAL inspection, injection, and inventory must reject symlinks and never touch targets."""
        write_wal(self.wal, [[1, 1], [1]])
        outside = self.tmp / "outside-target.bin"
        outside.write_bytes(b"DO-NOT-TOUCH" * 64)
        outside_before = outside.read_bytes()
        # Symlink segment inside wal_dir
        (self.wal / "seg-0002.wal").symlink_to(outside)
        with self.assertRaises(h.SafetyError):
            h.segment_paths(self.wal)
        with self.assertRaises(h.SafetyError):
            h.scan_wal_dir(self.wal)
        with self.assertRaises(h.SafetyError):
            h.inject_torn_tail(self.wal)
        with self.assertRaises(h.SafetyError):
            h.inject_midfile_corruption(self.wal)
        with self.assertRaises(h.SafetyError):
            h.snapshot_store_inventory(self.wal)
        self.assertEqual(outside.read_bytes(), outside_before)
        (self.wal / "seg-0002.wal").unlink()
        # Symlink wal_dir itself
        wal_link = self.tmp / "wal-link"
        wal_link.symlink_to(self.wal)
        with self.assertRaises(h.SafetyError):
            h.scan_wal_dir(wal_link)
        with self.assertRaises(h.SafetyError):
            h.inject_torn_tail(wal_link)
        # Path escaping pinned_root
        pinned = h.pin_dir(self.wal)
        try:
            with self.assertRaises(h.SafetyError):
                h.scan_segment(outside, pinned_root=pinned)
            with self.assertRaises(h.SafetyError):
                h._pwrite_durable(outside, 0, b"X", pinned_root=pinned)
        finally:
            pinned.close()
        self.assertEqual(outside.read_bytes(), outside_before)


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------


def obj_for(kind: str, name: str, gen: int, uid: str, rv: int, seed: int = 1) -> dict[str, Any]:
    o = h.build_object(kind, "ns", name, gen, random.Random(seed))
    o["metadata"].update(uid=uid, resourceVersion=str(rv))
    return o


def required_cm_event(ev_type: str, name: str, ns: str, uid: str, rv: int, gen: int = 2) -> tuple[Any, dict[str, Any]]:
    """A `RequiredWatchEvent` for one acknowledged ConfigMap write plus the exact watch event that satisfies it."""
    obj = h.build_object("ConfigMap", ns, name, gen, random.Random(f"{name}:{rv}"))
    obj["metadata"].update(uid=uid, resourceVersion=str(rv))
    req = h.RequiredWatchEvent(ev_type, "ConfigMap", "v1", ns, name, uid, rv, h.content_digest("ConfigMap", obj))
    return req, {"type": ev_type, "object": obj}


class TestVerdicts(unittest.TestCase):
    def ack(self, o: dict[str, Any], kind: str = "ConfigMap") -> Any:
        m = o["metadata"]
        return h.Ack(kind, "ns", m["name"], m["uid"], int(m["resourceVersion"]), h.content_digest(kind, o), 1, 0)

    def test_classify_matrix(self) -> None:
        o = obj_for("ConfigMap", "a", 1, "u1", 10)
        a = self.ack(o)
        newer = obj_for("ConfigMap", "a", 2, "u1", 12, seed=2)
        pend = h.Intent("PUT", h.content_digest("ConfigMap", newer), 2, 10)
        C = h.classify_key
        self.assertEqual(C("ConfigMap", a, None, 200, o)[0], h.VERDICT_OK)
        self.assertEqual(C("ConfigMap", a, None, 404, None)[0], h.VERDICT_LOST)
        self.assertEqual(C("ConfigMap", None, h.Intent("POST", "d", 1, 0), 404, None)[0], h.VERDICT_NOT_APPLIED)
        self.assertEqual(C("ConfigMap", a, pend, 200, newer)[0], h.VERDICT_ADOPTED)
        self.assertEqual(C("ConfigMap", a, pend, 200, o)[0], h.VERDICT_OK)
        self.assertEqual(C("ConfigMap", a, None, 200, newer)[0], h.VERDICT_CONTENT)
        self.assertEqual(C("ConfigMap", a, None, 200, obj_for("ConfigMap", "a", 1, "u2", 10))[0], h.VERDICT_UID)
        self.assertEqual(C("ConfigMap", a, None, 200, obj_for("ConfigMap", "a", 1, "u1", 9))[0], h.VERDICT_RV_REGRESSION)
        self.assertEqual(C("ConfigMap", a, None, 500, None)[0], h.VERDICT_STATUS)
        same_rv_new_content = obj_for("ConfigMap", "a", 2, "u1", 10, seed=2)
        self.assertEqual(C("ConfigMap", a, pend, 200, same_rv_new_content)[0], h.VERDICT_CONTENT)
        self.assertEqual(C("ConfigMap", None, None, 200, o)[0], h.VERDICT_CONTENT)
        with self.assertRaises(h.VerificationError):
            C("ConfigMap", a, None, 200, {**o, "metadata": {**o["metadata"], "resourceVersion": "abc"}})

    def _ledger_with(self, n: int) -> tuple[Any, dict[str, dict[str, Any]]]:
        led = h.OracleLedger(None)
        server: dict[str, dict[str, Any]] = {}
        for i in range(n):
            kind = list(h.KINDS)[i % 4]
            o = obj_for(kind, f"k{i}", 1, f"uid{i}", 100 + i, seed=i)
            server[h.object_key(kind, "ns", f"k{i}")] = o
            led.record_ack(h.object_key(kind, "ns", f"k{i}"), self.ack(o, kind))
        return led, server

    def fetch_from(self, server: dict[str, dict[str, Any]]) -> Any:
        def fetch(kind: str, ns: str, name: str) -> tuple[int, Any]:
            o = server.get(h.object_key(kind, ns, name))
            return (200, o) if o else (404, None)

        return fetch

    def test_single_dropped_ack_out_of_many_fails(self) -> None:
        led, server = self._ledger_with(64)
        self.assertEqual(h.verify_recovered(led, self.fetch_from(server), 1)["violations"], [])
        victim = sorted(server)[37]
        del server[victim]
        res = h.verify_recovered(led, self.fetch_from(server), 1)
        self.assertEqual([(v["key"], v["verdict"]) for v in res["violations"]], [(victim, h.VERDICT_LOST)])

    def test_rv_regression_and_corruption_detected(self) -> None:
        led, server = self._ledger_with(8)
        k1, k2, k3 = sorted(server)[:3]
        server[k1]["metadata"]["resourceVersion"] = "1"
        server[k2]["metadata"]["annotations"][h.PAYLOAD_ANNOTATION] = "tampered"
        server[k3]["metadata"]["uid"] = "other"
        res = h.verify_recovered(led, self.fetch_from(server), 1)
        got = {v["key"]: v["verdict"] for v in res["violations"]}
        self.assertEqual(got, {k1: h.VERDICT_RV_REGRESSION, k2: h.VERDICT_CONTENT, k3: h.VERDICT_UID})

    def test_uncertain_writes_adopted_or_cleared(self) -> None:
        led, server = self._ledger_with(2)
        k_land, k_lost = sorted(server)
        for k, land in ((k_land, True), (k_lost, False)):
            kind, _, name = h.split_key(k)
            newer = obj_for(kind, name, 2, server[k]["metadata"]["uid"], 500, seed=99)
            led.record_intent(k, "PUT", h.content_digest(kind, newer), 2, 100, 0)
            if land:
                server[k] = newer
        led.record_intent("ConfigMap/ns/never", "POST", "d", 1, 0, 0)
        res = h.verify_recovered(led, self.fetch_from(server), 1)
        self.assertEqual(res["violations"], [])
        self.assertEqual(res["verdicts"], {h.VERDICT_ADOPTED: 1, h.VERDICT_OK: 1, h.VERDICT_NOT_APPLIED: 1})
        self.assertEqual(led.acked[k_land].rv, 500)
        self.assertEqual(led.acked[k_land].via, "read")
        self.assertEqual(led.pending, {})

    def test_midfile_verdicts(self) -> None:
        V = h.midfile_verdict
        self.assertEqual(V("refused", []), ("refused-startup", True))
        self.assertEqual(V("ready", []), ("recovered-intact", True))
        self.assertEqual(V("ready", [{"verdict": h.VERDICT_LOST}]), ("silent-loss", False))
        self.assertEqual(V("ready", [{"verdict": h.VERDICT_RV_REGRESSION}]), ("silent-loss", False))
        self.assertEqual(V("ready", [{"verdict": h.VERDICT_LOST}, {"verdict": h.VERDICT_CONTENT}]), ("served-corrupt", False))
        self.assertEqual(V("timeout", []), ("not-ready-timeout", False))
        self.assertEqual(V("exit-0", []), ("not-ready-exit-0", False))

    def test_watch_sequence_checks(self) -> None:
        def ev(t: str, rv: int, name: str = "p", uid: str = "u") -> dict[str, Any]:
            return {"type": t, "object": {"metadata": {"name": name, "uid": uid, "resourceVersion": str(rv)}}}

        exp = [("ADDED", 11, "u"), ("MODIFIED", 12, "u"), ("DELETED", 0, "u")]
        self.assertEqual(h.check_watch_sequence([ev("ADDED", 11), ev("MODIFIED", 12), ev("DELETED", 13)], 10, "p", exp), [])
        self.assertTrue(h.check_watch_sequence([ev("ADDED", 11), ev("DELETED", 13)], 10, "p", exp))
        self.assertTrue(h.check_watch_sequence([ev("ADDED", 11), ev("MODIFIED", 11), ev("DELETED", 13)], 10, "p", exp))
        self.assertTrue(h.check_watch_sequence([ev("ADDED", 10), ev("MODIFIED", 12), ev("DELETED", 13)], 10, "p", exp))
        self.assertTrue(h.check_watch_sequence([ev("ADDED", 11), ev("MODIFIED", 12, uid="x"), ev("DELETED", 13)], 10, "p", exp))
        self.assertTrue(h.check_watch_sequence([{"type": "ERROR", "object": {"code": 500}}], 10, "p", []))

    def test_watch_resume_checks(self) -> None:
        """P1-7: resumed watch must deliver ordered post-cursor probe mutations or explicit 410 Gone."""
        def ev(t: str, rv: int, name: str = "watch-probe", uid: str = "u1") -> dict[str, Any]:
            return {"type": t, "object": {"metadata": {"name": name, "uid": uid, "resourceVersion": str(rv)}}}

        exp = [("ADDED", 21, "u1"), ("MODIFIED", 22, "u1"), ("DELETED", 23, "u1")]
        self.assertEqual(h.check_watch_resume(410, [], 15, "watch-probe", exp), ("http-410", []))
        self.assertEqual(
            h.check_watch_resume(200, [{"type": "ERROR", "object": {"code": 410}}], 15, "watch-probe", exp),
            ("expired-410", []),
        )
        ok_evs = [ev("ADDED", 21), ev("MODIFIED", 22), ev("DELETED", 23)]
        req, hist_ev = required_cm_event("MODIFIED", "cm-a", "ns", "ua", 17)
        self.assertEqual(h.check_watch_resume(200, [hist_ev, *ok_evs], 15, "watch-probe", exp, (), [req]), ("streamed", []))
        # R4 P1-9: an HTTP 200 resume with no pre-crash history oracle proves nothing and fails.
        outcome, errs = h.check_watch_resume(200, ok_evs, 15, "watch-probe", exp)
        self.assertEqual(outcome, "streamed-no-history-oracle")
        self.assertTrue(errs)
        # Empty 200 stream MUST fail when mutations happened after cursor
        outcome, errs = h.check_watch_resume(200, [], 15, "watch-probe", exp)
        self.assertEqual(outcome, "empty-stream")
        self.assertTrue(errs)
        # Missing/out-of-order probe events MUST fail
        outcome, errs = h.check_watch_resume(200, [ev("ADDED", 21), ev("DELETED", 23)], 15, "watch-probe", exp)
        self.assertEqual(outcome, "streamed-invalid")
        self.assertTrue(errs)
        # Stale event <= precrash_rv MUST fail
        outcome, errs = h.check_watch_resume(200, [ev("MODIFIED", 15, name="other"), *ok_evs], 15, "watch-probe", exp)
        self.assertEqual(outcome, "streamed-invalid")
        self.assertTrue(errs)

    def test_validate_write_response_rejects_bad_uid_or_nonincreasing_rv(self) -> None:
        """P1-6: PUT response must preserve expected UID and strictly increase RV before ledger update."""
        o = obj_for("ConfigMap", "k1", 2, "u1", 11)
        d = h.content_digest("ConfigMap", o)
        self.assertIsNone(h.validate_write_response("ConfigMap", "PUT", "u1", 10, d, o)[0])
        self.assertEqual(h.validate_write_response("ConfigMap", "PUT", "u1", 10, d, obj_for("ConfigMap", "k1", 2, "u-other", 11))[0], "ack-uid-mismatch")
        self.assertEqual(h.validate_write_response("ConfigMap", "PUT", "u1", 10, d, obj_for("ConfigMap", "k1", 2, "u1", 10))[0], "ack-rv-nonincreasing")
        self.assertEqual(h.validate_write_response("ConfigMap", "PUT", "u1", 10, d, obj_for("ConfigMap", "k1", 2, "u1", 9))[0], "ack-rv-nonincreasing")
        bad_content = obj_for("ConfigMap", "k1", 2, "u1", 11, seed=99)
        self.assertEqual(h.validate_write_response("ConfigMap", "PUT", "u1", 10, d, bad_content)[0], "ack-content-mismatch")
        # Also prove WriteLoad.write_once does NOT overwrite ledger.acked on rejected PUT response
        led = h.OracleLedger(None)
        prev = obj_for("ConfigMap", "k1", 1, "u1", 10)
        prev_ack = self.ack(prev)
        led.record_ack("ConfigMap/ns/k1", prev_ack)

        class _BadPutKube:
            def request(self, _m: str, _p: str, body: Any, timeout: float = 15.0, on_sent: Any = None) -> tuple[int, Any]:
                resp = json.loads(json.dumps(body))
                resp["metadata"]["uid"] = "u-mutated"
                resp["metadata"]["resourceVersion"] = "11"
                return 200, resp

        load = h.WriteLoad(_BadPutKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {"ConfigMap/ns/k1": ("u1", 10)})
        load.write_once("ConfigMap", "k1", random.Random(2))
        self.assertEqual(load.acks, 0)
        self.assertEqual(led.acked["ConfigMap/ns/k1"].uid, "u1")
        self.assertEqual(led.acked["ConfigMap/ns/k1"].rv, 10)
        self.assertEqual([v["verdict"] for v in load.violations], ["ack-uid-mismatch"])

    def test_validate_wal_corruption_refusal(self) -> None:
        """P1-8: midfile refusal must be a non-signal non-zero exit with WAL/CRC/corruption diagnostic."""
        self.assertEqual(h.validate_wal_corruption_refusal(3, "error: rk-wal corrupt: chain break in seg-0000.wal"), (True, "refused"))
        self.assertEqual(h.validate_wal_corruption_refusal(1, "ERROR WAL crc32c mismatch in segment"), (True, "refused"))
        # R4 P1-8b: the terminating diagnostic must itself be fatal-level; an un-levelled line never qualifies.
        self.assertEqual(h.validate_wal_corruption_refusal(3, "rk-wal corrupt: chain break in seg-0000.wal"), (False, "non-wal-refusal-exit-3"))
        self.assertEqual(
            h.validate_wal_corruption_refusal(1, "INFO rustkube: WAL CRC32C enabled\nERROR rk-wal corrupt: bad crc in seg-0000.wal"),
            (True, "refused"),
        )
        # R2-7: startup info banner "WAL CRC32C enabled" + unrelated HTTPS bind failure MUST be rejected
        self.assertEqual(
            h.validate_wal_corruption_refusal(
                1,
                "INFO rustkube: WAL CRC32C enabled\nERROR rustkube: failed to bind HTTPS listener 127.0.0.1:6443: address already in use",
            ),
            (False, "non-wal-refusal-exit-1"),
        )
        self.assertEqual(
            h.validate_wal_corruption_refusal(
                1,
                "WARN wal: ignoring old corrupt backup\nERROR server: failed to bind HTTPS 127.0.0.1:6443",
            ),
            (False, "non-wal-refusal-exit-1"),
        )
        self.assertEqual(
            h.validate_wal_corruption_refusal(
                1,
                "INFO rustkube: WAL CRC32C enabled\nERROR config: corrupt YAML syntax",
            ),
            (False, "non-wal-refusal-exit-1"),
        )
        self.assertEqual(h.validate_wal_corruption_refusal(42, "failed to bind port: address in use"), (False, "non-wal-refusal-exit-42"))
        self.assertEqual(h.validate_wal_corruption_refusal(-6, "WAL corrupt before abort"), (False, "signal-death-6"))
        self.assertEqual(h.validate_wal_corruption_refusal(-11, "segfault"), (False, "signal-death-11"))
        self.assertEqual(h.validate_wal_corruption_refusal(0, "WAL corrupt"), (False, "exit-0"))

    def test_wal_refusal_structured_trailer(self) -> None:
        """UX part 1 S1 render_text: `error:` line + indented code/cause/fix trailer (rc2 cpl-a2 midfile)."""
        rc2 = (
            "rustkube level=INFO component=process event=rlimit-nofile soft=1024->1048576\n"
            "error: start server: Storage: open durable RaftStore: rk-raft-store wal: open WAL (rk-wal corrupt: WAL "
            "chain break or corrupt segment header; refusing to start (nothing modified))\n"
            "  code:  storage\n"
        )
        self.assertEqual(h.validate_wal_corruption_refusal(1, rc2), (True, "refused"))
        full = rc2 + "  cause: the WAL failed validation\n  fix:   restore from a snapshot\n"
        self.assertEqual(h.validate_wal_corruption_refusal(1, full), (True, "refused"))
        # A non-WAL structured error stays non-WAL, trailer or not.
        bind = "error: start server: bind 127.0.0.1:6443: address already in use\n  code:  conflict.port-in-use\n"
        self.assertEqual(h.validate_wal_corruption_refusal(1, bind), (False, "non-wal-refusal-exit-1"))
        # A later unrelated fatal after the WAL error (with its own trailer) still rejects the refusal.
        later = rc2 + "error: start server: bind 127.0.0.1:6443: address already in use\n  code:  conflict.port-in-use\n"
        self.assertEqual(h.validate_wal_corruption_refusal(1, later), (False, "non-wal-refusal-exit-1"))
        # Trailer-looking lines that do NOT follow a fatal line are not dropped: still terminating, still rejected.
        orphan = "INFO rustkube: starting\n  code:  storage\n"
        self.assertEqual(h.validate_wal_corruption_refusal(1, orphan), (False, "non-wal-refusal-exit-1"))
        # A trailer separated from its error line by another log line is not attached: it stays terminating.
        detached = rc2.replace("  code:  storage\n", "INFO rustkube: shutting down\n  code:  storage\n")
        self.assertEqual(h.validate_wal_corruption_refusal(1, detached), (False, "non-wal-refusal-exit-1"))
        # Un-indented `code:` is not the trailer format.
        unindented = rc2.replace("  code:  storage", "code: storage")
        self.assertEqual(h.validate_wal_corruption_refusal(1, unindented), (False, "non-wal-refusal-exit-1"))

    def test_malformed_2xx_empty_body_followed_by_404_is_violation(self) -> None:
        """R2-5: 201 empty body (or any malformed 2xx) followed by 404 MUST fail as a writer violation."""
        for status, resp_body, expected_verdict in (
            (201, None, "ack-malformed-body"),
            (201, "not-json", "ack-malformed-body"),
            (201, {"metadata": {"name": "k1", "namespace": "ns", "resourceVersion": "1"}}, "ack-missing-uid"),
            (201, {"metadata": {"uid": "u1", "namespace": "ns", "resourceVersion": "1"}}, "ack-missing-name"),
            (201, {"metadata": {"name": "k1", "namespace": "ns", "uid": "u1", "resourceVersion": "bad"}}, "ack-invalid-rv"),
            (204, None, "ack-malformed-body"),
        ):
            led = h.OracleLedger(None)

            class _MalformedKube:
                def request(self, _m: str, _p: str, _body: Any, timeout: float = 15.0, on_sent: Any = None) -> tuple[int, Any]:
                    return status, resp_body

            load = h.WriteLoad(_MalformedKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
            load.write_once("ConfigMap", "k1", random.Random(1))
            self.assertEqual(load.acks, 0, (status, resp_body))
            self.assertEqual([v["verdict"] for v in load.violations], [expected_verdict], (status, resp_body))
            # Even when subsequent recovery returns 404, the write is NOT silently pending-not-applied:
            # the violation is already recorded on the writer and the pending intent was cleared.
            rec = h.verify_recovered(led, lambda _k, _ns, _n: (404, None), 1)
            self.assertEqual(rec["verdicts"].get(h.VERDICT_NOT_APPLIED, 0), 0)

    def test_pending_create_adoption_requires_valid_uid_and_positive_rv(self) -> None:
        """R2-6: pending POST must NOT be adopted if UID is missing/empty or resourceVersion <= 0."""
        base = h.build_object("ConfigMap", "ns", "c1", 1, random.Random(7))
        digest = h.content_digest("ConfigMap", base)
        pending = h.Intent("POST", digest, 1, 0)

        # Missing UID + RV "0"
        no_uid_zero_rv = json.loads(json.dumps(base))
        no_uid_zero_rv["metadata"]["resourceVersion"] = "0"
        v1, _ = h.classify_key("ConfigMap", None, pending, 200, no_uid_zero_rv)
        self.assertIn(v1, h.VIOLATIONS)
        self.assertEqual(v1, h.VERDICT_UID)

        # Empty UID + positive RV
        empty_uid = json.loads(json.dumps(base))
        empty_uid["metadata"].update(uid="", resourceVersion="5")
        v2, _ = h.classify_key("ConfigMap", None, pending, 200, empty_uid)
        self.assertEqual(v2, h.VERDICT_UID)

        # Valid UID + RV "0"
        zero_rv = json.loads(json.dumps(base))
        zero_rv["metadata"].update(uid="u-valid", resourceVersion="0")
        v3, _ = h.classify_key("ConfigMap", None, pending, 200, zero_rv)
        self.assertEqual(v3, h.VERDICT_RV_REGRESSION)

        # verify_recovered rejects partially applied create and NEVER adopts it into ledger.acked
        led = h.OracleLedger(None)
        led.record_intent("ConfigMap/ns/c1", "POST", digest, 1, 0, 0)
        res = h.verify_recovered(led, lambda _k, _ns, _n: (200, no_uid_zero_rv), 1)
        self.assertEqual(len(res["violations"]), 1)
        self.assertNotIn("ConfigMap/ns/c1", led.acked)

        # Valid UID + positive RV IS adopted
        valid = json.loads(json.dumps(base))
        valid["metadata"].update(uid="u-valid", resourceVersion="1")
        v4, _ = h.classify_key("ConfigMap", None, pending, 200, valid)
        self.assertEqual(v4, h.VERDICT_ADOPTED)
        res_ok = h.verify_recovered(led, lambda _k, _ns, _n: (200, valid), 1)
        self.assertEqual(res_ok["violations"], [])
        self.assertEqual(led.acked["ConfigMap/ns/c1"].uid, "u-valid")
        self.assertEqual(led.acked["ConfigMap/ns/c1"].rv, 1)

    def test_kill_workload_coverage_checks(self) -> None:
        """P1-3: require acks across ALL 4 resource kinds and concurrent in-flight writes during kills."""
        all_kinds = {k: 5 for k in h.KINDS}
        self.assertEqual(h.check_kill_workload_coverage([{"inflight_at_kill": 2}], all_kinds), [])
        for kind in h.KINDS:
            missing = {**all_kinds, kind: 0}
            errs = h.check_kill_workload_coverage([{"inflight_at_kill": 2}], missing)
            self.assertTrue(any(kind in e for e in errs), (kind, errs))
        idle_errs = h.check_kill_workload_coverage([{"inflight_at_kill": 0}, {"inflight_at_kill": 0}], all_kinds)
        self.assertTrue(any("idle" in e for e in idle_errs), idle_errs)

    def test_scoped_run_outcome_vs_full_gate_pass_and_strict_durability(self) -> None:
        def full_runtime_checks(n: int) -> dict[str, Any]:
            return {
                "runtime": "real", "readoption_checks": n, "readoption_verified": True,
                "leak_checks": n, "leaks": [], "leak_checks_verified": True, "teardown_leak_free": True,
            }

        """P1-1 & P1-2: prep-pass vs PASS/counts_for_gate, and strict no_acknowledged_write_lost."""
        def make_rep(
            *,
            kill_cycles: int = 1000,
            kills_under_load: int = 1000,
            scenarios: tuple[str, ...] = h.SCENARIOS,
            fake_runtime: bool = False,
            kill_dur_viol: int = 0,
            midfile_refused: bool = True,
            runtime_checks: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            sc: dict[str, Any] = {}
            if runtime_checks is None:
                runtime_checks = (
                    {"runtime": "fake"} if fake_runtime else full_runtime_checks(kill_cycles)
                )
            if "kill" in scenarios:
                sc["kill"] = {
                    "runtime_checks": runtime_checks,
                    "passed": kill_dur_viol == 0,
                    "kill_cycles": kill_cycles,
                    "kills_under_write_load": kills_under_load,
                    "idle_kills": kill_cycles - kills_under_load,
                    "lost_acknowledged_writes": 0,
                    "durability_violations": kill_dur_viol,
                    "recovery_verified": kill_dur_viol == 0,
                    "readback_status": "verified" if kill_dur_viol == 0 else "violations",
                }
            if "watch" in scenarios:
                sc["watch"] = {"passed": True}
            if "torn-tail" in scenarios:
                sc["torn-tail"] = {
                    "passed": True,
                    "lost_acknowledged_writes": 0,
                    "durability_violations": 0,
                    "recovery_verified": True,
                    "readback_status": "verified",
                }
            if "midfile" in scenarios:
                sc["midfile"] = {
                    "passed": True,
                    "lost_acknowledged_writes": 0,
                    "durability_violations": 0,
                    "recovery_verified": not midfile_refused,
                    "readback_status": "not-applicable-refused" if midfile_refused else "verified",
                }
            argv_tpl = ["server", "--wal-fdatasync"] + (["--fake-runtime"] if fake_runtime else [])
            rep: dict[str, Any] = {
                "passed": all(v["passed"] for v in sc.values()),
                "scenarios": sc,
                "server_argv_template": argv_tpl,
            }
            rep["exit_criteria"] = h.exit_criteria(rep)
            return rep

        # Full gate run satisfies every criterion (incl. real-runtime evidence) -> PASS + counts_for_gate=True
        full = make_rep()
        self.assertEqual(full["exit_criteria"]["not_covered_here"], [])
        self.assertEqual(full["exit_criteria"]["runtime"], "real")
        self.assertTrue(full["exit_criteria"]["no_acknowledged_write_lost"])
        self.assertEqual(h.compute_run_outcome(full, h.EXIT_PASS), ("PASS", True, []))
        # < 1000 kill cycles -> prep-pass, counts_for_gate=False
        partial_cycles = make_rep(kill_cycles=10, kills_under_load=10)
        out, gate, gaps = h.compute_run_outcome(partial_cycles, h.EXIT_PASS)
        self.assertEqual((out, gate), ("prep-pass", False))
        self.assertIn("kill-cycles-below-target", gaps)
        # Subset scenarios -> prep-pass, counts_for_gate=False
        subset = make_rep(scenarios=("kill", "watch"))
        out, gate, gaps = h.compute_run_outcome(subset, h.EXIT_PASS)
        self.assertEqual((out, gate), ("prep-pass", False))
        self.assertIn("incomplete-scenarios", gaps)
        # --fake-runtime even with 1000 cycles -> prep-pass, counts_for_gate=False
        fake_rt = make_rep(fake_runtime=True)
        out, gate, gaps = h.compute_run_outcome(fake_rt, h.EXIT_PASS)
        self.assertEqual((out, gate), ("prep-pass", False))
        self.assertIn("fake-runtime-uncovered-criteria", gaps)
        # P1-2: corrupt_content (lost=0, durability_violations=1) -> no_acknowledged_write_lost MUST be False
        corrupt = make_rep(kill_dur_viol=1)
        self.assertFalse(corrupt["exit_criteria"]["no_acknowledged_write_lost"])
        self.assertEqual(h.compute_run_outcome(corrupt, h.EXIT_FAIL)[0], "FAIL")
        # P1-2: midfile-only refused-startup -> no_acknowledged_write_lost MUST be False + not-applicable-refused
        mf_only = make_rep(scenarios=("midfile",), midfile_refused=True)
        self.assertFalse(mf_only["exit_criteria"]["no_acknowledged_write_lost"])
        self.assertEqual(mf_only["exit_criteria"]["no_acknowledged_write_lost_status"], "not-applicable-refused")
        self.assertEqual(h.compute_run_outcome(mf_only, h.EXIT_PASS)[:2], ("prep-pass", False))

    def test_r3_6_unicode_rv_is_protocol_violation_not_transport_error(self) -> None:
        """R3 P1-6: a 201 whose resourceVersion is a Unicode digit is an ack violation, never a transport error."""
        base = h.build_object("ConfigMap", "ns", "k1", 1, random.Random(1))
        d = h.content_digest("ConfigMap", base)
        for bad in ("\u00b2", "\u0661\u0662", "\uff11", "+1", " 1", "1" * 30, "", "0x1"):
            o = json.loads(json.dumps(base))
            o["metadata"].update(uid="u1", resourceVersion=bad)
            self.assertEqual(h.validate_write_response("ConfigMap", "POST", None, 0, d, o)[0], "ack-invalid-rv", repr(bad))
            self.assertIsNone(h.strict_rv(bad), repr(bad))
            with self.assertRaises(h.VerificationError):
                h.parse_rv(bad)
        self.assertEqual(h.strict_rv("42"), 42)

        class _SuperscriptKube:
            def request(self, _m: str, _p: str, body: Any, timeout: float = 15.0, on_sent: Any = None) -> tuple[int, Any]:
                resp = json.loads(json.dumps(body))
                resp["metadata"].update(uid="u1", resourceVersion="\u00b2")
                return 201, resp

        led = h.OracleLedger(None)
        load = h.WriteLoad(_SuperscriptKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        load.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not load.violations:
            time.sleep(0.01)
        load.stop()
        self.assertEqual(load.errors, 0, "malformed 201 must never be counted as a transport error")
        self.assertTrue(load.violations)
        self.assertEqual({v["verdict"] for v in load.violations}, {"ack-invalid-rv"})
        self.assertEqual(led.acked, {})
        # Any exception raised while validating a 2xx is a recorded violation, not a transport error.
        led2 = h.OracleLedger(None)
        load2 = h.WriteLoad(_SuperscriptKube(), led2, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        with mock.patch.object(h, "validate_write_response", side_effect=ValueError("invalid literal for int()")):
            load2.write_once("ConfigMap", "k1", random.Random(1))
        self.assertEqual(load2.errors, 0)
        self.assertEqual([v["verdict"] for v in load2.violations], ["ack-validation-error"])
        self.assertEqual(led2.pending, {})

    def test_r3_7_terminating_diagnostic_must_be_wal_corruption(self) -> None:
        """R3 P1-7: a WARN about a corrupt WAL backup followed by an unrelated fatal error is NOT a WAL refusal."""
        V = h.validate_wal_corruption_refusal
        non = (False, "non-wal-refusal-exit-1")
        self.assertEqual(V(1, "WARN rk-wal: ignoring corrupt WAL backup seg-0000.wal.bak\nFATAL configuration file missing"), non)
        self.assertEqual(V(1, "fake-rustkube: WARN rk-wal: ignoring corrupt WAL backup\nfake-rustkube: FATAL configuration file missing"), non)
        self.assertEqual(V(1, "WARN rk-wal: corrupt segment seg-0001.wal (bad crc)"), non)
        self.assertEqual(V(1, "INFO wal: chain break repaired from checkpoint"), non)
        self.assertEqual(V(1, "ERROR rk-wal: corrupt frame (bad crc) in seg-0000.wal\nerror: start single-node server: tls: bad certificate"), non)
        self.assertEqual(V(1, "ERROR rk-wal: corrupt frame in seg-0000.wal\nERROR config: missing file\nERROR rk-wal: corrupt"), non)
        self.assertEqual(V(1, "ERROR rk-wal: chain break in seg-0001.wal\nlistener: address already in use"), non)
        self.assertEqual(V(1, "WARN rk-wal: ignoring corrupt WAL backup\nusage: rustkube-server-single server [flags]"), non)
        # Real rustkube-server-single terminating format, and fatal-level WAL lines, qualify.
        self.assertEqual(V(1, "INFO starting\nerror: start single-node server: rk-wal: corrupt: chain break at seg-0001.wal"), (True, "refused"))
        self.assertEqual(V(1, "WARN rk-wal: slow fsync\nERROR rk-wal: crc32c mismatch in seg-0000.wal\nINFO shutting down"), (True, "refused"))
        self.assertEqual(V(3, "fake-rustkube: error: WAL corrupt: chain break in seg-0001.wal; refusing"), (True, "refused"))
        # R4 P1-8b: ANY later non-levelled diagnostic after the WAL error is the real terminating one.
        self.assertEqual(V(1, "WARN rk-wal: slow fsync\nERROR rk-wal: crc32c mismatch in seg-0000.wal\nshutting down"), non)
        self.assertEqual(V(3, "fake-rustkube: WAL corrupt: chain break in seg-0001.wal; refusing"), (False, "non-wal-refusal-exit-3"))

    def test_r3_8_watch_resume_200_must_replay_precrash_history(self) -> None:
        """R3 P1-8: an HTTP 200 resume that drops acknowledged pre-crash updates fails; 410 stays accepted."""
        def ev(t: str, rv: int, name: str = "watch-probe", uid: str = "u1") -> dict[str, Any]:
            return {"type": t, "object": {"metadata": {"name": name, "uid": uid, "resourceVersion": str(rv)}}}

        exp = [("ADDED", 21, "u1"), ("MODIFIED", 22, "u1"), ("DELETED", 23, "u1")]
        probe = [ev("ADDED", 21), ev("MODIFIED", 22), ev("DELETED", 23)]
        req, good = required_cm_event("MODIFIED", "configmap-seq-0", "ns", "cu", 17)
        hist = [req]
        self.assertEqual(h.check_watch_resume(410, [], 15, "watch-probe", exp, (), hist), ("http-410", []))
        self.assertEqual(
            h.check_watch_resume(200, [{"type": "ERROR", "object": {"code": 410}}], 15, "watch-probe", exp, (), hist),
            ("expired-410", []),
        )
        outcome, errs = h.check_watch_resume(200, probe, 15, "watch-probe", exp, (), hist)
        self.assertEqual(outcome, "streamed-missing-history")
        self.assertTrue(errs)
        # Same name but wrong rv/uid does not satisfy the history requirement.
        for field, value in (("resourceVersion", "18"), ("uid", "other")):
            wrong = json.loads(json.dumps(good))
            wrong["object"]["metadata"][field] = value
            self.assertEqual(h.check_watch_resume(200, [wrong, *probe], 15, "watch-probe", exp, (), hist)[0], "streamed-missing-history")
        self.assertEqual(h.check_watch_resume(200, [good, *probe], 15, "watch-probe", exp, (), hist), ("streamed", []))
        # Ledger oracle: distinct acked ConfigMap writes strictly after the cursor, as exact watch events.
        led = h.OracleLedger(None)
        led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "ua", 10, "d", 1, 0))
        led.record_ack("Secret/ns/s", h.Ack("Secret", "ns", "s", "us", 11, "d", 1, 0))
        led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "ua", 12, "d2", 2, 0))
        led.record_ack("ConfigMap/ns/b", h.Ack("ConfigMap", "ns", "b", "ub", 13, "d", 1, 0, "read"))
        self.assertEqual(led.acks_after("ConfigMap", "ns", 10), [
            h.RequiredWatchEvent("MODIFIED", "ConfigMap", "v1", "ns", "a", "ua", 12, "d2"),
            h.RequiredWatchEvent("ADDED", "ConfigMap", "v1", "ns", "b", "ub", 13, "d"),
        ])


    def test_r4_8_level_parsed_first_and_actual_last_diagnostic_terminates(self) -> None:
        """R4 P1-8: an INFO line is never fatal; a later non-WAL diagnostic overrides an earlier WAL error."""
        V = h.validate_wal_corruption_refusal
        S = h.diagnostic_severity
        # (a) Level first: message-body words never upgrade an explicitly levelled line.
        self.assertEqual(S("INFO previous worker panicked at corrupt WAL backup seg-0000.wal"), "nonfatal")
        self.assertEqual(S("DEBUG rk-wal: fatal-looking corrupt frame"), "nonfatal")
        self.assertEqual(S("2026-12-06T00:00:00Z WARNING error: rk-wal corrupt"), "nonfatal")
        self.assertEqual(S("thread 'main' panicked at crates/rk-wal/src/lib.rs:1: corrupt"), "fatal")
        self.assertEqual(S("error: start single-node server: rk-wal: corrupt"), "fatal")
        self.assertEqual(S("fake-rustkube: FATAL configuration file missing"), "fatal")
        non = (False, "non-wal-refusal-exit-1")
        self.assertEqual(V(1, "INFO previous worker panicked at corrupt WAL backup seg-0000.wal"), non)
        self.assertEqual(V(1, "INFO previous worker panicked at corrupt WAL backup\nstartup aborted: out of memory"), non)
        # (b) The ACTUAL last non-empty diagnostic terminates: anything after the WAL error rejects it.
        wal_err = "ERROR rk-wal: corrupt frame (bad crc) in seg-0000.wal"
        for later in ("startup aborted: out of memory", "bind failed", "config missing", "ERROR runtime: out of memory"):
            self.assertEqual(V(1, f"{wal_err}\n{later}"), non, later)
        self.assertEqual(V(1, wal_err), (True, "refused"))
        self.assertEqual(V(1, f"INFO starting\n{wal_err}\nDEBUG exiting"), (True, "refused"))

    def test_r5_13_level_only_parsed_from_log_prefix(self) -> None:
        """R5 P1-13: a level word in the message body never hides the actual terminating diagnostic."""
        V = h.validate_wal_corruption_refusal
        S = h.diagnostic_severity
        non = (False, "non-wal-refusal-exit-1")
        wal_err = "ERROR rk-wal: corrupt frame (bad crc) in seg-0000.wal"
        # Astra R5: the WAL error is NOT the terminating diagnostic here.
        self.assertEqual(S("startup aborted: invalid DEBUG setting"), "unleveled")
        self.assertEqual(V(1, f"{wal_err}\nstartup aborted: invalid DEBUG setting"), non)
        for body in ("listener: WARN threshold exceeded", "config: INFO block missing", "aborted (TRACE disabled)"):
            self.assertEqual(S(body), "unleveled", body)
            self.assertEqual(V(1, f"{wal_err}\n{body}"), non, body)
        self.assertEqual(S("error: config: INFO level rejected"), "fatal")
        # Supported prefixes are still parsed.
        self.assertEqual(h.log_level("2026-12-06T07:41:50.123456Z  INFO rk_wal: replay"), "INFO")
        self.assertEqual(h.log_level("\x1b[2m2026-12-06T07:41:50Z\x1b[0m \x1b[33m WARN\x1b[0m rk_wal: slow"), "WARN")
        self.assertEqual(h.log_level("[2026-12-06T07:41:50Z ERROR rk_wal] corrupt"), "ERROR")
        self.assertEqual(h.log_level("[DEBUG] x"), "DEBUG")
        self.assertEqual(h.log_level("rustkube-server-single: WARN rk-wal: x"), "WARN")
        self.assertEqual(h.log_level('{"level":"debug","fields":{"message":"panicked at corrupt WAL"}}'), "DEBUG")
        self.assertIsNone(h.log_level("startup aborted: invalid DEBUG setting"))
        self.assertIsNone(h.log_level("INFORMATIONAL banner"))
        self.assertEqual(V(1, f"INFO starting\n{wal_err}\nDEBUG exiting"), (True, "refused"))
        self.assertEqual(V(1, f"{wal_err}\n2026-12-06T07:41:50Z DEBUG exiting"), (True, "refused"))

    def test_r4_10_resumed_watch_event_must_match_every_field(self) -> None:
        """R4 P1-10: type, kind, apiVersion, namespace, name, uid, rv and payload are ALL checked."""
        def pev(t: str, rv: int) -> dict[str, Any]:
            return {"type": t, "object": {"metadata": {"name": "watch-probe", "uid": "u1", "resourceVersion": str(rv)}}}

        exp = [("ADDED", 21, "u1"), ("MODIFIED", 22, "u1"), ("DELETED", 23, "u1")]
        probe = [pev("ADDED", 21), pev("MODIFIED", 22), pev("DELETED", 23)]
        req, good = required_cm_event("MODIFIED", "cm-a", "ns", "ua", 17)
        self.assertIsNone(h.watch_event_mismatch(good, req))
        self.assertEqual(h.check_watch_resume(200, [good, *probe], 15, "watch-probe", exp, (), [req]), ("streamed", []))

        def variant(path: tuple[str, ...], value: Any) -> dict[str, Any]:
            ev = json.loads(json.dumps(good))
            cur = ev
            for k in path[:-1]:
                cur = cur[k]
            cur[path[-1]] = value
            return ev

        cases = {
            "type": variant(("type",), "ADDED"),
            "kind": variant(("object", "kind"), "Secret"),
            "apiVersion": variant(("object", "apiVersion"), "v2"),
            "namespace": variant(("object", "metadata", "namespace"), "other-ns"),
            "name": variant(("object", "metadata", "name"), "cm-b"),
            "uid": variant(("object", "metadata", "uid"), "u-other"),
            "resourceVersion": variant(("object", "metadata", "resourceVersion"), "18"),
            "payload": variant(("object", "data", "payload"), "tampered"),
        }
        # Astra's exact case: a synthetic ADDED Secret in another namespace with other data, same name/rv/uid.
        astra = variant(("type",), "ADDED")
        astra["object"].update(kind="Secret", data={"x": "eQ=="})
        astra["object"]["metadata"]["namespace"] = "elsewhere"
        cases["astra-synthetic-secret"] = astra
        for field, ev in cases.items():
            self.assertIsNotNone(h.watch_event_mismatch(ev, req), field)
            self.assertEqual(
                h.check_watch_resume(200, [ev, *probe], 15, "watch-probe", exp, (), [req])[0],
                "streamed-missing-history",
                field,
            )
        for field in ("type", "kind", "apiVersion", "namespace", "payload"):
            self.assertEqual(h.watch_event_mismatch(cases[field], req), field)
        # The oracle never conflates create and update: first ack of (name, uid) is ADDED, later ones MODIFIED.
        led = h.OracleLedger(None)
        led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "ua", 5, "d1", 1, 0))
        led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "ua", 6, "d2", 2, 0))
        self.assertEqual([r.type for r in led.acks_after("ConfigMap", "ns", 0)], ["ADDED", "MODIFIED"])
        self.assertEqual([r.type for r in led.acks_after("ConfigMap", "ns", 5)], ["MODIFIED"])

    def test_r4_9_post_cursor_ack_wait_and_200_resume_needs_history_oracle(self) -> None:
        """R4 P1-9: the kill side waits for a post-cursor ConfigMap ack; a 200 resume without one fails."""
        led = h.OracleLedger(None)
        led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "ua", 5, "d1", 1, 0))
        t0 = time.monotonic()
        self.assertEqual(h.await_post_cursor_acks(led, "ConfigMap", "ns", 5, 0.3), 0)
        self.assertGreaterEqual(time.monotonic() - t0, 0.25, "must wait (bounded) for a post-cursor ack")
        timer = threading.Timer(
            0.2, lambda: led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "ua", 9, "d2", 2, 0))
        )
        timer.start()
        try:
            self.assertEqual(h.await_post_cursor_acks(led, "ConfigMap", "ns", 5, 10.0), 1)
        finally:
            timer.cancel()
        self.assertEqual(h.await_post_cursor_acks(led, "ConfigMap", "ns", 5, 10.0, abort=lambda: True), 1)

# ---------------------------------------------------------------------------
# Ledger
# ---------------------------------------------------------------------------


class TestLedger(unittest.TestCase):
    def test_every_record_fsynced_and_reload_matches(self) -> None:
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-led-"))
        try:
            path = tmp / "l.jsonl"
            real_fsync = os.fsync
            with mock.patch("os.fsync", side_effect=real_fsync) as fs:
                led = h.OracleLedger(path)
                led.record_intent("ConfigMap/ns/a", "POST", "d1", 1, 0, 0)
                led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "u", 5, "d1", 1, 0))
                led.record_intent("ConfigMap/ns/a", "PUT", "d2", 2, 5, 0)
                led.record_intent("Secret/ns/b", "POST", "d3", 1, 0, 0)
                led.record_clear("Secret/ns/b", "not-applied")
                led.record_event("kill", cycle=0, inflight=1)
                self.assertEqual(fs.call_count, 6)
            led.close()
            again = h.OracleLedger.load(path)
            self.assertEqual(again.acked, led.acked)
            self.assertEqual(again.pending, led.pending)
            self.assertEqual(set(again.pending), {"ConfigMap/ns/a"})
            self.assertEqual(again.max_acked_rv, 5)
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_ack_rv_regression_recorded(self) -> None:
        led = h.OracleLedger(None)
        led.record_ack("k/n/a", h.Ack("ConfigMap", "n", "a", "u", 9, "d", 1, 0))
        led.record_ack("k/n/a", h.Ack("ConfigMap", "n", "a", "u", 7, "d", 2, 0))
        self.assertEqual(led.ack_rv_regressions, [{"key": "k/n/a", "previous_rv": 9, "rv": 7}])

    def test_ledger_io_errors_not_swallowed_and_write_before_memory(self) -> None:
        """P1-4: ENOSPC/short-write/fsync errors raise LedgerIOError without mutating in-memory state."""
        import errno as _errno

        self.assertFalse(issubclass(h.LedgerIOError, h.TRANSPORT_ERRORS))
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-lio-"))
        try:
            path = tmp / "l.jsonl"
            led = h.OracleLedger(path)
            ack1 = h.Ack("ConfigMap", "ns", "a", "u1", 5, "d1", 1, 0)
            led.record_ack("ConfigMap/ns/a", ack1)
            # ENOSPC on os.write -> LedgerIOError, memory unchanged
            with mock.patch("os.write", side_effect=OSError(_errno.ENOSPC, "No space left on device")):
                with self.assertRaises(h.LedgerIOError):
                    led.record_intent("ConfigMap/ns/b", "POST", "d2", 1, 0, 0)
                with self.assertRaises(h.LedgerIOError):
                    led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "u1", 6, "d2", 2, 0))
            self.assertEqual(led.pending, {})
            self.assertEqual(led.acked["ConfigMap/ns/a"].rv, 5)
            # Short write -> LedgerIOError, memory unchanged
            with mock.patch("os.write", return_value=3):
                with self.assertRaises(h.LedgerIOError):
                    led.record_intent("ConfigMap/ns/b", "POST", "d2", 1, 0, 0)
            self.assertEqual(led.pending, {})
            # fsync failure -> LedgerIOError, memory unchanged
            with mock.patch("os.fsync", side_effect=OSError(_errno.EIO, "I/O error")):
                with self.assertRaises(h.LedgerIOError):
                    led.record_ack("ConfigMap/ns/b", h.Ack("ConfigMap", "ns", "b", "u2", 7, "d2", 1, 0))
            self.assertNotIn("ConfigMap/ns/b", led.acked)
            # WriteLoad._run must surface LedgerIOError as fatal_error, NOT swallow as transport error
            class _NoopKube:
                def request(self, *_a: Any, **_kw: Any) -> tuple[int, Any]:
                    raise AssertionError("must fail on record_intent before HTTP request")

            load = h.WriteLoad(_NoopKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
            with mock.patch("os.write", side_effect=OSError(_errno.ENOSPC, "No space left")):
                load.start()
                load.stop()
            self.assertIsInstance(load.fatal_error, h.LedgerIOError)
            self.assertEqual(load.errors, 0)
            led.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_kill_boundary_holds_lock_and_recovery_reloads_disk_ledger(self) -> None:
        """P1-4: kill boundary holds ledger lock across fsync+kill, and verify_recovered reloads from disk."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-lreload-"))
        try:
            path = tmp / "l.jsonl"
            led = h.OracleLedger(path)
            o = obj_for("ConfigMap", "a", 1, "u1", 10)
            led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "u1", 10, h.content_digest("ConfigMap", o), 1, 0))
            observed: dict[str, Any] = {}

            def _kill_fn() -> None:
                observed["locked"] = led._lock.locked()
                lines = path.read_text(encoding="utf-8").splitlines()
                observed["last_rec"] = json.loads(lines[-1])

            inf, killed = led.try_kill_boundary(0, lambda: 3, _kill_fn, require_inflight=True)
            self.assertTrue(killed)
            self.assertEqual(inf, 3)
            self.assertTrue(observed["locked"])
            self.assertEqual(observed["last_rec"]["t"], "kill")
            self.assertEqual(observed["last_rec"]["inflight"], 3)
            # Clear in-memory state; verify_recovered MUST still catch lost key by reloading persisted file!
            led.acked.clear()
            res = h.verify_recovered(led, lambda _k, _ns, _n: (404, None), 1)
            self.assertTrue(res["reloaded_from_disk"])
            self.assertEqual([(v["key"], v["verdict"]) for v in res["violations"]], [("ConfigMap/ns/a", h.VERDICT_LOST)])
            led.close()
            # Truncated JSON line on disk must raise LedgerIOError on load
            with open(path, "ab") as fh:
                fh.write(b'{"t":"ack","truncated":')
            with self.assertRaises(h.LedgerIOError):
                h.OracleLedger.load(path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_inflight_dropping_to_zero_before_sigkill_not_counted_under_load(self) -> None:
        """R2-4: cycle whose inflight count drops to 0 before SIGKILL dispatch is NOT counted under load."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-idlekill-"))
        try:
            path = tmp / "l.jsonl"
            led = h.OracleLedger(path)
            # Simulate inflight=2 before ledger fsync, dropping to 0 by the time SIGKILL would dispatch.
            samples = iter([2, 0, 0])
            kill_called = [0]

            def _kill() -> None:
                kill_called[0] += 1

            # With require_inflight=True: must abort without firing kill_fn and return (0, False)
            inf, killed = led.try_kill_boundary(0, lambda: next(samples), _kill, require_inflight=True)
            self.assertEqual((inf, killed), (0, False))
            self.assertEqual(kill_called[0], 0)

            # With require_inflight=False: fires kill_fn, returns 0 (idle, NOT under-write-load)
            samples2 = iter([2, 0, 0])
            inf2, killed2 = led.try_kill_boundary(0, lambda: next(samples2), _kill, require_inflight=False)
            self.assertEqual((inf2, killed2), (0, True))
            self.assertEqual(kill_called[0], 1)

            # WriteLoad.dispatch_kill returns 0 when all requests finished before send_sigkill fires
            class _NoopKube:
                def request(self, *_a: Any, **_kw: Any) -> tuple[int, Any]:
                    return 201, {}

            load = h.WriteLoad(_NoopKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
            req_id = load._enter_inflight()
            load._mark_sent(req_id)  # R5 P1-5: handed to the transport
            load._exit_inflight(req_id, aborted=False)
            self.assertEqual(load.dispatch_kill(lambda: None), 0)
            # And returns >= 1 when a request is genuinely active across send_sigkill (or aborted during it)
            req_id2 = load._enter_inflight()
            load._mark_sent(req_id2)  # R5 P1-5: handed to the transport
            self.assertEqual(load.dispatch_kill(lambda: None), 1)
            load._exit_inflight(req_id2, aborted=True)
            self.assertEqual(load.aborted_at_kill_count(), 1)
            # If a request completes cleanly (aborted=False) during send_sigkill before dispatch completes,
            # it is not counted as active across/aborted by SIGKILL.
            req_id3 = load._enter_inflight()
            load._mark_sent(req_id3)  # R5 P1-5: handed to the transport
            self.assertEqual(load.dispatch_kill(lambda: load._exit_inflight(req_id3, aborted=False)), 0)
            # R4 P1-3: a request that ended INSIDE the SIGKILL syscall window is ambiguous and never counted.
            req_id4 = load._enter_inflight()
            load._mark_sent(req_id4)  # R5 P1-5: handed to the transport
            self.assertEqual(load.dispatch_kill(lambda: load._exit_inflight(req_id4, aborted=True)), 0)
            led.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r3_5_request_failing_before_dispatch_not_counted_under_load(self) -> None:
        """R3 P1-5: a request that timed out BEFORE SIGKILL dispatch never qualifies the kill as under-load."""
        led = h.OracleLedger(None)

        class _TimeoutKube:
            def request(self, *_a: Any, **_kw: Any) -> tuple[int, Any]:
                raise TimeoutError("timed out")

        load = h.WriteLoad(_TimeoutKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        orig_exit = load._exit_inflight
        dispatched: list[int] = []
        kills = [0]

        def _exit_after_late_kill(req_id: int, **kw: Any) -> None:
            # SIGKILL lands after the request already failed but before its bookkeeping ran.
            if not dispatched:
                dispatched.append(load.dispatch_kill(lambda: kills.__setitem__(0, kills[0] + 1)))
            orig_exit(req_id, **kw)

        load._exit_inflight = _exit_after_late_kill  # type: ignore[method-assign]
        with self.assertRaises(TimeoutError):
            load.write_once("ConfigMap", "k1", random.Random(1))
        self.assertEqual(kills[0], 1)
        self.assertEqual(dispatched, [0], "request that failed before dispatch must not count as in flight at SIGKILL")
        self.assertEqual(load.aborted_at_kill_count(), 0)
        # A request still in flight at dispatch that fails afterwards IS counted.
        load2 = h.WriteLoad(_TimeoutKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        rid = load2._enter_inflight()
        load2._mark_sent(rid)  # R5 P1-5: handed to the transport
        self.assertEqual(load2.dispatch_kill(lambda: None), 1)
        load2._stamp_done(rid)
        load2._exit_inflight(rid, aborted=True)
        self.assertEqual(load2.aborted_at_kill_count(), 1)
        # End-to-end through try_kill_boundary: an idle (failed-before-kill) dispatch reports 0 in flight.
        load3 = h.WriteLoad(_TimeoutKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        rid3 = load3._enter_inflight()
        load3._mark_sent(rid3)  # R5 P1-5: handed to the transport
        stamp = load3._stamp_done(rid3)
        inf, killed = led.try_kill_boundary(
            0, lambda: load3.inflight, lambda: load3.dispatch_kill(lambda: load3._exit_inflight(rid3, aborted=True, done_ns=stamp))
        )
        self.assertEqual((inf, killed), (0, True))

    def test_r3_p2_skipped_dispatch_marks_kill_skipped(self) -> None:
        """R3 P2: a durable "kill" record whose dispatch was skipped is followed by a durable "kill-skipped"."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-killskip-"))
        try:
            path = tmp / "l.jsonl"
            led = h.OracleLedger(path)
            samples = iter([2, 0])
            inf, killed = led.try_kill_boundary(3, lambda: next(samples), lambda: None, require_inflight=True)
            self.assertEqual((inf, killed), (0, False))
            recs = [json.loads(x) for x in path.read_text().splitlines()]
            self.assertEqual([r["t"] for r in recs], ["kill", "kill-skipped"])
            self.assertEqual(recs[1]["cycle"], 3)
            led.close()
            h.OracleLedger.load(path)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


    def test_r4_3_request_failing_inside_dispatch_before_syscall_not_counted(self) -> None:
        """R4 P1-3: a request that fails after the active set is sampled but before SIGKILL is never 'under load'."""
        led = h.OracleLedger(None)

        class _Kube:
            def request(self, *_a: Any, **_kw: Any) -> tuple[int, Any]:
                raise TimeoutError("timed out")

        # Astra's exact ordering: active set sampled -> request fails -> SIGKILL syscall executes.
        load = h.WriteLoad(_Kube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        rid = load._enter_inflight()
        load._mark_sent(rid)  # R5 P1-5: handed to the transport
        syscalls = [0]

        def _fail_then_kill() -> None:
            load._stamp_done(rid)  # the transport call failed BEFORE the kill syscall ran
            syscalls[0] += 1  # ... the SIGKILL syscall
        inflight = load.dispatch_kill(_fail_then_kill)
        load._exit_inflight(rid, aborted=True)
        self.assertEqual(syscalls[0], 1)
        self.assertEqual(inflight, 0, "already-failed request must not count as in flight at SIGKILL")
        self.assertEqual(load.aborted_at_kill_count(), 0)
        inf, killed = led.try_kill_boundary(0, lambda: 1, lambda: inflight)
        self.assertEqual((inf, killed), (0, True))
        # Racing thread: its exchange fails while dispatch holds the lock; the end timestamp is
        # taken BEFORE blocking on the lock, so it still sorts before the syscall completes.
        load2 = h.WriteLoad(_Kube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        rid2 = load2._enter_inflight()
        load2._mark_sent(rid2)  # R5 P1-5: handed to the transport
        stamped: list[int] = []
        racer = threading.Thread(target=lambda: stamped.append(load2._stamp_done(rid2)))

        def _kill_while_racer_blocked() -> None:
            racer.start()
            time.sleep(0.2)  # racer has failed and is blocked on the dispatch lock
            self.assertEqual(stamped, [])
        snapshot2 = load2.dispatch_kill(_kill_while_racer_blocked)
        racer.join(timeout=5)
        load2._exit_inflight(rid2, aborted=True)
        self.assertEqual(len(stamped), 1)
        self.assertLessEqual(stamped[0], load2._kill_done_ns)
        self.assertEqual(load2.aborted_at_kill_count(), 0)
        # R5 P1-6: whatever the pre-join snapshot said, the FINALIZED scenario gate fields say idle.
        fin2 = load2.finalize_kill(snapshot2)
        self.assertEqual(
            (fin2["inflight_at_kill"], fin2["writes_aborted_at_kill"], fin2["kill_mode"]), (0, 0, "idle")
        )
        self.assertEqual(fin2["inflight_at_dispatch_snapshot"], snapshot2)
        self.assertEqual(h.kill_load_summary([fin2]), (0, 1))
        # Control: a request still open after the syscall returned, then aborted, IS counted.
        load3 = h.WriteLoad(_Kube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        rid3 = load3._enter_inflight()
        load3._mark_sent(rid3)  # R5 P1-5: handed to the transport
        self.assertEqual(load3.dispatch_kill(lambda: None), 1)
        load3._exit_inflight(rid3, aborted=True)
        self.assertEqual(load3.aborted_at_kill_count(), 1)
        fin3 = load3.finalize_kill(1)
        self.assertEqual((fin3["inflight_at_kill"], fin3["kill_mode"]), (1, "under-write-load"))
        self.assertEqual(h.kill_load_summary([fin3]), (1, 0))

    def test_r5_5_registered_but_unsubmitted_write_never_qualifies_kill(self) -> None:
        """R5 P1-5: a write registered in flight but not yet handed to the transport never makes a kill 'under load'."""
        for submitted in (False, True):
            led = h.OracleLedger(None)
            entered, release = threading.Event(), threading.Event()

            class _PausedKube:
                def request(self, *_a: Any, on_sent: Any = None, **_kw: Any) -> tuple[int, Any]:
                    if submitted and on_sent is not None:
                        on_sent()  # the request bytes reached the transport
                    entered.set()
                    release.wait(10)  # writer paused (before transport if not submitted)
                    raise ConnectionResetError("server SIGKILLed")

            load = h.WriteLoad(_PausedKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
            errs: list[BaseException] = []

            def _writer() -> None:
                try:
                    load.write_once("ConfigMap", "k1", random.Random(1))
                except BaseException as e:  # noqa: BLE001
                    errs.append(e)

            t = threading.Thread(target=_writer)
            t.start()
            self.assertTrue(entered.wait(10))
            self.assertEqual(load.inflight, 1, "the write is registered")
            self.assertEqual(load.sent_inflight, 1 if submitted else 0)
            self.assertEqual(load.wait_for_inflight(0.1), 1 if submitted else 0)
            inf, killed = led.try_kill_boundary(0, lambda: load.sent_inflight, lambda: None, require_inflight=True)
            self.assertEqual((inf, killed), (1, True) if submitted else (0, False))
            snapshot = load.dispatch_kill(lambda: None)
            release.set()
            t.join(timeout=10)
            self.assertEqual(len(errs), 1)
            fin = load.finalize_kill(snapshot)
            if submitted:
                self.assertEqual((snapshot, fin["inflight_at_kill"], fin["writes_aborted_at_kill"], fin["kill_mode"]),
                                 (1, 1, 1, "under-write-load"))
            else:
                self.assertEqual((snapshot, fin["inflight_at_kill"], fin["writes_aborted_at_kill"], fin["kill_mode"]),
                                 (0, 0, 0, "idle"), "an unsubmitted write must never qualify the kill")
        # KubeClient fires `on_sent` only AFTER the request was handed to a connected transport.
        kc = h.KubeClient.__new__(h.KubeClient)
        calls: list[str] = []

        class _Conn:
            def request(self, *_a: Any, **_kw: Any) -> None:
                calls.append("request")
                raise ConnectionRefusedError("connect failed")

            def close(self) -> None:
                pass

        kc.connect = lambda _t: _Conn()  # type: ignore[method-assign]
        with self.assertRaises(ConnectionRefusedError):
            kc.request("POST", "/x", {"a": 1}, on_sent=lambda: calls.append("sent"))
        self.assertEqual(calls, ["request"], "a request that never reached the transport must not be stamped sent")

    def test_r5_6_kill_gate_finalized_only_after_writers_join(self) -> None:
        """R5 P1-6: a completion stamped before the kill but recorded after dispatch never counts; no pre-join finalize."""
        led = h.OracleLedger(None)

        class _Kube:
            def request(self, *_a: Any, **_kw: Any) -> tuple[int, Any]:
                raise TimeoutError("unused")

        load = h.WriteLoad(_Kube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        rid = load._enter_inflight()
        load._mark_sent(rid)
        done: list[int] = []
        # The exchange completes during the dispatch (stamp taken pre-lock) but its
        # recording waits on the dispatch lock until after dispatch_kill returned.
        snapshot = load.dispatch_kill(lambda: done.append(time.monotonic_ns()))
        self.assertEqual(snapshot, 1, "the pre-join dispatch snapshot still counts it")
        load._exit_inflight(rid, aborted=False, done_ns=done[0])
        fin = load.finalize_kill(snapshot)
        self.assertEqual((fin["inflight_at_kill"], fin["writes_aborted_at_kill"], fin["kill_mode"]), (0, 0, "idle"))
        self.assertEqual(fin["inflight_at_dispatch_snapshot"], 1)
        under, idle = h.kill_load_summary([fin])
        self.assertEqual((under, idle), (0, 1))
        self.assertTrue(h.check_kill_workload_coverage([fin], {k: 1 for k in h.KINDS}))
        # Finalizing while any writer is still running is refused.
        gate = threading.Event()
        load.threads = [threading.Thread(target=gate.wait, args=(10,), daemon=True)]
        load.threads[0].start()
        with self.assertRaises(h.VerificationError):
            load.finalize_kill(snapshot)
        gate.set()
        load.threads[0].join(timeout=10)
        self.assertEqual(load.finalize_kill(snapshot)["inflight_at_kill"], 0)

    def test_r6_5_write_paused_between_sent_stamp_and_lock_counted_interrupted(self) -> None:
        """R6 P1-5/P1-6: a write stamped sent BEFORE the SIGKILL but recorded after dispatch is still counted.

        Astra R6 repro: two HTTPS writes, `require_inflight=True`. One completes; the other
        is handed to the transport (its `_mark_sent()` timestamp precedes the SIGKILL
        syscall) but pauses before taking the dispatch lock, so dispatch omits its id. It
        is then disconnected by the SIGKILL. Post-join finalization must count it as an
        interrupted, aborted write and must NOT mark the cycle idle.
        """
        led = h.OracleLedger(None)
        entered, go_send, release, stamped = threading.Event(), threading.Event(), threading.Event(), threading.Event()
        writer: list[threading.Thread] = []

        class _PausedKube:
            def request(self, *_a: Any, on_sent: Any = None, **_kw: Any) -> tuple[int, Any]:
                entered.set()
                go_send.wait(10)
                on_sent()  # request bytes reached the transport: stamp pre-lock, then block on the lock
                release.wait(10)
                raise ConnectionResetError("server SIGKILLed")

        load = h.WriteLoad(_PausedKube(), led, "ns", ("ConfigMap",), 1, 1, 1, 0, {})
        # Write B: sent, still in flight at the boundary check, completes just before the SIGKILL.
        rid_b = load._enter_inflight()
        load._mark_sent(rid_b)
        errs: list[BaseException] = []

        def _writer() -> None:
            try:
                load.write_once("ConfigMap", "k1", random.Random(1))
            except BaseException as e:  # noqa: BLE001
                errs.append(e)

        real_ns = time.monotonic_ns

        def _ns() -> int:
            v = real_ns()
            if go_send.is_set() and writer and threading.current_thread() is writer[0]:
                stamped.set()  # write A's `_mark_sent()` took its (pre-lock) send timestamp
            return v

        t = threading.Thread(target=_writer)
        writer.append(t)
        with mock.patch.object(h.time, "monotonic_ns", _ns):
            t.start()
            self.assertTrue(entered.wait(10))
            with load._inflight_cond:  # write A will pause between its send timestamp and this lock
                go_send.set()
                self.assertTrue(stamped.wait(10))
                b_done_ns = real_ns()
                self.assertEqual(load.sent_inflight, 1, "write A's send is not yet recorded")
                inf, killed = led.try_kill_boundary(
                    0, lambda: load.sent_inflight, lambda: load.dispatch_kill(lambda: None), require_inflight=True
                )
            self.assertEqual((inf, killed), (1, True))
            self.assertEqual(load._kill_pre_reqs, frozenset({rid_b}), "dispatch omitted the paused write A")
            load._exit_inflight(rid_b, aborted=False, done_ns=b_done_ns)  # B completed before the SIGKILL
            release.set()
            t.join(timeout=10)
        self.assertFalse(t.is_alive())
        self.assertEqual([type(e) for e in errs], [ConnectionResetError])
        (rid_a,) = set(load._sent_ns) - {rid_b}
        self.assertLessEqual(load._sent_ns[rid_a], load._kill_started_ns or 0, "A was sent before the SIGKILL")
        self.assertIn(rid_a, load._aborted_reqs)
        fin = load.finalize_kill(inf)
        self.assertEqual(
            (fin["inflight_at_kill"], fin["writes_aborted_at_kill"], fin["kill_mode"]), (1, 1, "under-write-load"),
            "a sent write disconnected by the SIGKILL must be counted even if dispatch omitted it",
        )
        self.assertEqual(fin["inflight_at_dispatch_snapshot"], 1)
        self.assertEqual(load.aborted_at_kill_count(), 1)
        self.assertEqual(h.kill_load_summary([fin]), (1, 0))

    def test_r6_12_interrupted_start_leaves_no_writer_running(self) -> None:
        """R6 P1-12: KeyboardInterrupt between (or inside) writer thread starts; stop() joins every launched writer."""
        for spawn_second in (False, True):
            led = h.OracleLedger(None)

            class _SlowKube:
                def request(self, *_a: Any, **_kw: Any) -> tuple[int, Any]:
                    time.sleep(0.3)
                    raise TimeoutError("slow")

                def get(self, *_a: Any, **_kw: Any) -> tuple[int, Any]:
                    time.sleep(0.3)
                    raise TimeoutError("slow")

            load = h.WriteLoad(_SlowKube(), led, "ns", ("ConfigMap",), 3, 1, 1, 0, {})
            real_start = threading.Thread.start

            def _start(t: threading.Thread) -> None:
                if t is load.threads[1]:
                    if spawn_second:
                        real_start(t)  # OS thread spawned, then the interrupt lands
                    raise KeyboardInterrupt
                real_start(t)

            with mock.patch.object(threading.Thread, "start", _start):
                with self.assertRaises(KeyboardInterrupt):
                    load.start()
            self.assertTrue(load.threads[0].is_alive(), "the first writer is running")
            self.assertIsNone(load.threads[2].ident, "the third writer never started")
            load.stop()
            self.assertTrue(load._stop.is_set())
            self.assertEqual([t.name for t in load.threads if t.is_alive()], [], f"spawn_second={spawn_second}")

    def test_r4_7_unlinked_or_replaced_ledger_fails_closed(self) -> None:
        """R4 P1-7: recovery reads the pinned ledger FD; an unlinked/replaced ledger never yields 0 checked keys."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-ledswap-"))
        try:
            o = obj_for("ConfigMap", "a", 1, "u1", 10)
            ack = h.Ack("ConfigMap", "ns", "a", "u1", 10, h.content_digest("ConfigMap", o), 1, 0)
            gone = lambda _k, _ns, _n: (404, None)  # noqa: E731
            # (1) Renamed-over by an empty replacement: writes and recovery both fail closed.
            path = tmp / "l.jsonl"
            led = h.OracleLedger(path)
            led.record_ack("ConfigMap/ns/a", ack)
            repl = tmp / "empty.jsonl"
            repl.write_text("")
            os.replace(repl, path)
            with self.assertRaises(h.LedgerIOError):
                h.verify_recovered(led, gone, 1)
            with self.assertRaises(h.LedgerIOError):
                led.record_event("probe")
            led.close()
            # (2) Unlinked: recovery fails closed instead of reading a vanished oracle.
            path2 = tmp / "l2.jsonl"
            led2 = h.OracleLedger(path2)
            led2.record_ack("ConfigMap/ns/a", ack)
            path2.unlink()
            with self.assertRaises(h.LedgerIOError):
                h.verify_recovered(led2, gone, 1)
            led2.close()
            # (3) Path renamed away (inode still linked): recovery still reads the pinned oracle.
            path3 = tmp / "l3.jsonl"
            led3 = h.OracleLedger(path3)
            led3.record_ack("ConfigMap/ns/a", ack)
            os.rename(path3, tmp / "moved.jsonl")
            path3.write_text("")
            led3.acked.clear()
            res = h.verify_recovered(led3, gone, 1)
            self.assertEqual(res["checked"], 1)
            self.assertEqual([v["verdict"] for v in res["violations"]], [h.VERDICT_LOST])
            led3.close()
            # (4) A pre-existing file is never adopted as a ledger.
            with self.assertRaises(h.LedgerIOError):
                h.OracleLedger(path3)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

# ---------------------------------------------------------------------------
# Safety / identity / argv
# ---------------------------------------------------------------------------

MOUNTINFO = """\
22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/root rw
23 22 0:22 / /tmp rw,nosuid shared:2 - tmpfs tmpfs rw
24 22 0:23 / /srv/rk\\040data rw shared:3 - btrfs /dev/sdb rw
25 24 0:24 / /srv/rk\\040data/ram rw shared:4 - ramfs none rw
"""


class TestSafety(unittest.TestCase):
    def test_identity(self) -> None:
        ok = {"gitCommit": "rustkube", "compiler": "rustc", "gitVersion": "v1.37.0"}
        self.assertEqual(h.verify_server_identity(ok)["gitCommit"], "rustkube")
        for bad in ({**ok, "gitCommit": "abc123"}, {**ok, "compiler": "gc"}, {"compiler": "rustc"}, "nope"):
            with self.assertRaises(h.SafetyError):
                h.verify_server_identity(bad)

    def test_server_argv_durable_wal_only(self) -> None:
        argv = h.build_server_argv(pathlib.Path("/b/rustkube-server-single"), pathlib.Path("/d"), 1234, ["--no-controllers"])
        self.assertIn("--wal-fdatasync", argv)
        self.assertNotIn("--allow-volatile-wal", argv)
        self.assertNotIn("--ephemeral", argv)
        self.assertEqual(argv[1:3], ["server", "--single-node"])
        self.assertIn("127.0.0.1:1234", argv)
        for bad in ("--allow-volatile-wal", "--allow-volatile-wal=true", "--ephemeral", "--data-dir=/x", "--wal-fdatasync"):
            with self.assertRaises(h.SafetyError):
                h.build_server_argv(pathlib.Path("/b"), pathlib.Path("/d"), 1, [bad])

    def test_filesystem_type_longest_prefix_and_escapes(self) -> None:
        with mock.patch("os.path.realpath", side_effect=lambda p: str(p)):
            ft = lambda p: h.filesystem_type(pathlib.Path(p), MOUNTINFO)  # noqa: E731
            self.assertEqual(ft("/home/x"), "ext4")
            self.assertEqual(ft("/tmp/x"), "tmpfs")
            self.assertEqual(ft("/tmpx"), "ext4")
            self.assertEqual(ft("/srv/rk data/w"), "btrfs")
            self.assertEqual(ft("/srv/rk data/ram/w"), "ramfs")

    def test_refuse_volatile(self) -> None:
        for fs in ("tmpfs", "ramfs", "devtmpfs"):
            with self.assertRaises(h.SafetyError):
                h.refuse_volatile(pathlib.Path("/w"), lambda _p, fs=fs: fs)
        self.assertEqual(h.refuse_volatile(pathlib.Path("/w"), lambda _p: "btrfs"), "btrfs")

    def test_wal_lock_probe(self) -> None:
        import fcntl

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-lock-"))
        try:
            self.assertTrue(h.wal_lock_free(tmp / "missing"))
            self.assertTrue(h.wal_lock_free(tmp))
            fd = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertFalse(h.wal_lock_free(tmp))
            os.close(fd)
            self.assertTrue(h.wal_lock_free(tmp))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_content_digest_ignores_server_and_controller_fields(self) -> None:
        for kind in h.KINDS:
            o = h.build_object(kind, "ns", "n", 3, random.Random(5))
            d = h.content_digest(kind, o)
            o2 = json.loads(json.dumps(o))
            o2["metadata"].update(uid="u", resourceVersion="9", generation=4, creationTimestamp="2026-01-01T00:00:00Z")
            o2["metadata"]["annotations"]["deployment.kubernetes.io/revision"] = "2"
            o2["metadata"]["labels"]["controller.kubernetes.io/extra"] = "ignored"
            o2["status"] = {"x": 1}
            if kind == "Deployment":
                o2["spec"]["strategy"] = {"type": "RollingUpdate"}
                o2["spec"]["template"]["spec"]["restartPolicy"] = "Always"
                o2["spec"]["template"]["spec"]["containers"][0]["imagePullPolicy"] = "IfNotPresent"
            self.assertEqual(h.content_digest(kind, o2), d, kind)
            o2["metadata"]["annotations"][h.PAYLOAD_ANNOTATION] = "other"
            self.assertNotEqual(h.content_digest(kind, o2), d, kind)

    def test_content_digest_covers_all_harness_fields(self) -> None:
        """P1-5: mutating ANY harness-supplied application field must change content_digest."""
        # Deployment: container image, container name, selector, template labels, replicas, metadata labels
        dep = h.build_object("Deployment", "ns", "d1", 1, random.Random(1))
        d0 = h.content_digest("Deployment", dep)
        mutations: list[tuple[str, Any]] = [
            ("image", lambda o: o["spec"]["template"]["spec"]["containers"][0].__setitem__("image", "evil/img:9")),
            ("container_name", lambda o: o["spec"]["template"]["spec"]["containers"][0].__setitem__("name", "other")),
            ("selector", lambda o: o["spec"]["selector"]["matchLabels"].__setitem__("app", "tampered")),
            ("template_label", lambda o: o["spec"]["template"]["metadata"]["labels"].__setitem__("app", "tampered")),
            ("replicas", lambda o: o["spec"].__setitem__("replicas", 3)),
            ("meta_label", lambda o: o["metadata"]["labels"].__setitem__("app", "tampered")),
        ]
        for label, fn in mutations:
            copy = json.loads(json.dumps(dep))
            fn(copy)
            self.assertNotEqual(h.content_digest("Deployment", copy), d0, f"Deployment {label} not in digest")
        # Secret: type and data
        sec = h.build_object("Secret", "ns", "s1", 1, random.Random(2))
        sd0 = h.content_digest("Secret", sec)
        sec_type = json.loads(json.dumps(sec))
        sec_type["type"] = "kubernetes.io/tls"
        self.assertNotEqual(h.content_digest("Secret", sec_type), sd0)
        # Lease: holderIdentity and leaseDurationSeconds
        lease = h.build_object("Lease", "ns", "l1", 1, random.Random(3))
        ld0 = h.content_digest("Lease", lease)
        lease_dur = json.loads(json.dumps(lease))
        lease_dur["spec"]["leaseDurationSeconds"] = 999
        self.assertNotEqual(h.content_digest("Lease", lease_dur), ld0)
        # ConfigMap: data
        cm = h.build_object("ConfigMap", "ns", "c1", 1, random.Random(4))
        cd0 = h.content_digest("ConfigMap", cm)
        cm_gen = json.loads(json.dumps(cm))
        cm_gen["data"]["gen"] = "999"
        self.assertNotEqual(h.content_digest("ConfigMap", cm_gen), cd0)

    def test_write_report_atomic_0600_and_refuses_symlinks(self) -> None:
        """P1-11: write_report uses exclusive 0600 temp file + atomic replace, refusing symlinks."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-rep-"))
        try:
            rep_path = tmp / "report.json"
            h.write_report(rep_path, {"ok": True})
            self.assertEqual(oct(rep_path.stat().st_mode & 0o777), "0o600")
            self.assertEqual(json.loads(rep_path.read_text()), {"ok": True})
            self.assertEqual([p.name for p in tmp.iterdir()], ["report.json"])
            # Symlink destination refused, target untouched
            target = tmp / "victim.txt"
            target.write_text("KEEP")
            sym = tmp / "sym-report.json"
            sym.symlink_to(target)
            with self.assertRaises(h.SafetyError):
                h.write_report(sym, {"ok": False})
            self.assertEqual(target.read_text(), "KEEP")
            # Symlink parent directory refused
            real_dir = tmp / "real"
            real_dir.mkdir()
            sym_dir = tmp / "symdir"
            sym_dir.symlink_to(real_dir)
            with self.assertRaises(h.SafetyError):
                h.write_report(sym_dir / "report.json", {"ok": False})
            # CLI refuses symlink --report-out before starting anything
            with fake_env() as env:
                code, rep = env.run(["--report-out", str(sym)])
                self.assertEqual(code, h.EXIT_REFUSED)
                self.assertIn("symlink", rep["error"])
                self.assertEqual(env.argvs(), [])
                self.assertEqual(target.read_text(), "KEEP")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_remove_pinned_tree_refuses_mount_boundary(self) -> None:
        """P1-12: remove_pinned_tree checks raw-bytes mountinfo and refuses mount crossings."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-pin-"))
        try:
            sub = tmp / "run"
            sub.mkdir()
            (sub / "sub").mkdir()
            (sub / "sub" / "f.txt").write_text("keep")
            pinned = h.pin_dir(sub)
            try:
                # Raw-bytes mountinfo showing a child mount inside pinned.path (plus non-UTF-8 mount elsewhere)
                fake_mi = (
                    b"10 1 0:10 / / rw - ext4 /dev/root rw\n"
                    b"11 10 0:11 / /mnt/\xffbad\\040dir rw - ext4 /dev/sdb rw\n"
                    + f"999 {pinned.mnt_id} 0:99 / {os.path.realpath(sub)}/sub rw - tmpfs tmpfs rw\n".encode()
                )
                with self.assertRaises(h.SafetyError):
                    h.remove_pinned_tree(pinned, mountinfo_bytes=fake_mi)
                self.assertTrue((sub / "sub" / "f.txt").is_file(), "must not delete across mount boundary")
                # Also verify fd_mount_id mismatch on child dir refuses crossing
                real_mnt_id = h.fd_mount_id
                calls = [0]

                def _changed_mnt(fd: int) -> int:
                    calls[0] += 1
                    return real_mnt_id(fd) if calls[0] <= 1 else real_mnt_id(fd) + 999

                with mock.patch.object(h, "fd_mount_id", side_effect=_changed_mnt):
                    with self.assertRaises(h.SafetyError):
                        h.remove_pinned_tree(pinned, mountinfo_bytes=b"10 1 0:10 / / rw - ext4 /dev/root rw\n")
                self.assertTrue((sub / "sub" / "f.txt").is_file())
            finally:
                pinned.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_expired_pgid_sid_pid_reuse_not_selected_or_killed(self) -> None:
        """R2-1: expired pgid/sid/pid with a new start time must NOT be selected or killed; reaped procs retire records."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-pidreuse-"))
        unrelated: subprocess.Popen[bytes] | None = None
        try:
            # Start an unrelated session leader (with a child in its own pgid/sid).
            unrelated = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "import subprocess, sys, time; "
                    "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                    "time.sleep(60)",
                ],
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.15)
            info = h.proc_stat_info(unrelated.pid)
            self.assertIsNotNone(info)
            assert_info = info if info is not None else ("", 0, 0, 0, 0)
            real_start = assert_info[4]
            stale_start = max(1, real_start - 100)
            self.assertNotEqual(stale_start, real_start)

            # Simulate a ServerProcess retaining historical pgid/sid/pid records for the reused PID
            # with the OLD process's start time.
            sp = h.ServerProcess(pathlib.Path("/bin/true"), tmp / "data", tmp, "reuse", [])
            sp.owned_procs[unrelated.pid] = stale_start
            sp.owned_pgids[unrelated.pid] = stale_start
            sp.owned_sids[unrelated.pid] = stale_start

            targets = sp.snapshot_owned_descendants()
            self.assertEqual(targets, [], "reused PID/pgid/sid with new start time MUST NOT be selected")
            self.assertNotIn(unrelated.pid, sp.owned_procs)
            self.assertNotIn(unrelated.pid, sp.owned_pgids)
            self.assertNotIn(unrelated.pid, sp.owned_sids)

            # Direct cleanup and kill_owned_pids with stale start time must leave unrelated process alive.
            self.assertEqual(sp.cleanup(), [])
            self.assertEqual(h.kill_owned_pids([(unrelated.pid, stale_start)]), [])
            self.assertIsNone(unrelated.poll(), "unrelated process MUST remain alive")

            # Verify owned process retirement immediately after wait_exit()
            sp2 = h.ServerProcess(pathlib.Path("/bin/true"), tmp / "data2", tmp, "retire", [])
            (tmp / "data2").mkdir(parents=True, exist_ok=True)
            sp2.argv = [sys.executable, "-c", "import time; time.sleep(0.05)"]
            sp2.start()
            self.assertTrue(sp2.owned_procs)
            self.assertTrue(sp2.owned_pgids)
            self.assertTrue(sp2.owned_sids)
            self.assertTrue(sp2.owner_tokens)
            self.assertEqual(sp2.wait_exit(), 0)
            self.assertEqual(sp2.owned_procs, {})
            self.assertEqual(sp2.owned_pgids, {})
            self.assertEqual(sp2.owned_sids, {})
            self.assertEqual(sp2.owner_tokens, set())
        finally:
            if unrelated is not None:
                try:
                    os.killpg(unrelated.pid, signal.SIGKILL)
                except OSError:
                    pass
                unrelated.wait(timeout=5)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_swapped_work_dir_entry_cannot_redirect_deletion(self) -> None:
        """R2-3: swapping the run-dir entry before or after pinning cannot redirect deletion onto pre-existing data."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-swap-"))
        try:
            work = tmp / "work"
            work.mkdir(mode=0o700)
            # Case 1: Pre-existing 0700 directory with data swapped in between mkdir and open
            victim = tmp / "victim-preexisting"
            victim.mkdir(mode=0o700)
            precious = victim / "precious.txt"
            precious.write_text("DO-NOT-DELETE")
            real_mkdir = os.mkdir
            swapped_away: list[pathlib.Path] = []

            def _swap_dir_on_mkdir(path: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
                real_mkdir(path, mode, dir_fd=dir_fd)
                created = work / str(path)
                moved = tmp / f"moved-{path}"
                os.rename(created, moved)
                swapped_away.append(moved)
                os.rename(victim, created)

            with mock.patch("os.mkdir", side_effect=_swap_dir_on_mkdir):
                with self.assertRaises(h.SafetyError):
                    h.create_pinned_run_dir(work)
            # Victim was renamed into work/<name>, and its precious data MUST NOT be deleted
            remaining_precious = list(work.glob("*/precious.txt"))
            self.assertEqual(len(remaining_precious), 1)
            self.assertEqual(remaining_precious[0].read_text(), "DO-NOT-DELETE")
            os.rename(remaining_precious[0].parent, victim)

            # Case 2: Symlink swapped in between mkdir and open
            def _swap_symlink_on_mkdir(path: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
                real_mkdir(path, mode, dir_fd=dir_fd)
                created = work / str(path)
                moved = tmp / f"moved-sym-{path}"
                os.rename(created, moved)
                swapped_away.append(moved)
                created.symlink_to(victim)

            with mock.patch("os.mkdir", side_effect=_swap_symlink_on_mkdir):
                with self.assertRaises(h.SafetyError):
                    h.create_pinned_run_dir(work)
            self.assertEqual(precious.read_text(), "DO-NOT-DELETE")

            # Case 3: Directory entry swapped AFTER create_pinned_run_dir, BEFORE remove_pinned_tree
            for p in list(work.iterdir()):
                if p.is_symlink():
                    p.unlink()
            pinned = h.create_pinned_run_dir(work)
            try:
                (pinned.path / "harness.tmp").write_text("ephemeral")
                moved_real = tmp / "moved-real-run-dir"
                os.rename(pinned.path, moved_real)
                os.rename(victim, pinned.path)
                with self.assertRaises(h.SafetyError):
                    h.remove_pinned_tree(pinned)
                # Pre-existing victim data MUST remain completely intact!
                self.assertEqual((pinned.path / "precious.txt").read_text(), "DO-NOT-DELETE")
                self.assertTrue((moved_real / "harness.tmp").is_file())
            finally:
                pinned.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r3_1_leaderless_pgid_sid_needs_independent_ownership_evidence(self) -> None:
        """R3 P1-1: once the leader is gone, numeric PGID/SID + starttime lower bound never selects a process."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-leaderless-"))
        children: list[int] = []
        try:
            token = f"rk-cpl-test-{os.getpid()}-{random.getrandbits(32):08x}"
            for with_token in (False, True):
                child_env = dict(os.environ)
                if with_token:
                    child_env[h.OWNER_ENV_VAR] = token
                # Unrelated session/group leader that forks a long-lived child and exits immediately.
                leader = subprocess.Popen(
                    [sys.executable, "-c",
                     "import os, subprocess, sys; "
                     "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], env=dict(os.environ), "
                     "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
                     "print(c.pid, flush=True)"],
                    start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, env=child_env, text=True,
                )
                out, _ = leader.communicate(timeout=30)
                child = int(out.strip())
                children.append(child)
                info = h.proc_stat_info(child)
                self.assertIsNotNone(info)
                cinfo = info if info is not None else ("", 0, 0, 0, 0)
                self.assertEqual((cinfo[2], cinfo[3]), (leader.pid, leader.pid), "child must keep the dead leader's pgid/sid")
                self.assertIsNone(h.proc_stat_info(leader.pid), "leader must be gone (reaped)")
                sp = h.ServerProcess(pathlib.Path("/bin/true"), tmp / "data", tmp, "leaderless", [])
                sp.owned_pgids[leader.pid] = 0
                sp.owned_sids[leader.pid] = 0
                if with_token:
                    sp.owner_tokens.add(f"{h.OWNER_ENV_VAR}={token}".encode())
                pids = [pid for pid, _ in sp.snapshot_owned_descendants()]
                self.assertNotIn(leader.pid, sp.owned_pgids)
                self.assertNotIn(leader.pid, sp.owned_sids)
                if with_token:
                    self.assertIn(child, pids, "owner-token evidence still selects a genuinely owned orphan")
                else:
                    self.assertNotIn(child, pids, "leaderless numeric pgid/sid MUST NOT select an unrelated process")
                    self.assertEqual(sp.cleanup(), [])
                    self.assertIsNotNone(h.proc_stat_info(child), "unrelated process MUST remain alive")
        finally:
            h.kill_pids(children)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r3_2_unsignalable_or_rescanned_owned_process_counts_as_survivor(self) -> None:
        """R3 P1-2: pidfd_open failure and the final ownership scan both keep an owned survivor reported."""
        import errno as _errno

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-survivor-"))
        victim = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(0.1)
            info = h.proc_stat_info(victim.pid)
            self.assertIsNotNone(info)
            start = (info if info is not None else ("", 0, 0, 0, 0))[4]
            eperm = OSError(_errno.EPERM, "Operation not permitted")
            with mock.patch("os.pidfd_open", side_effect=eperm):
                self.assertEqual(h.kill_owned_pids([(victim.pid, start)], wait=0.2), [victim.pid])
            self.assertIsNone(victim.poll())
            sp = h.ServerProcess(pathlib.Path("/bin/true"), tmp / "data", tmp, "survivor", [])
            sp.owned_procs[victim.pid] = start
            with mock.patch("os.pidfd_open", side_effect=eperm):
                self.assertEqual(sp.cleanup(), [victim.pid])
            # Even if the kill step (wrongly) reports nothing, the final ownership scan is authoritative.
            with mock.patch.object(h, "kill_owned_pids", return_value=[]):
                self.assertEqual(sp.cleanup(), [victim.pid])
            self.assertIsNone(victim.poll())
            self.assertEqual(sp.cleanup(), [])
            self.assertEqual(victim.wait(timeout=10), -signal.SIGKILL)
        finally:
            if victim.poll() is None:
                victim.kill()
                victim.wait(timeout=5)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r3_4_untrusted_parent_refused_and_swapped_run_dir_cannot_redirect_writes(self) -> None:
        """R3 P1-4: group-writable parent refused; log/data-dir writes never follow a swapped run-dir pathname."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-redirect-"))
        pinned: Any = None
        sp: Any = None
        try:
            work = tmp / "work"
            work.mkdir()
            for mode, ok in ((0o770, False), (0o707, False), (0o1770, True), (0o700, True)):
                os.chmod(work, mode)
                if ok:
                    p = h.create_pinned_run_dir(work)
                    h.remove_pinned_tree(p)
                else:
                    with self.assertRaises(h.SafetyError, msg=oct(mode)):
                        h.create_pinned_run_dir(work)
                self.assertEqual(list(work.iterdir()), [], oct(mode))
            group_writable_ancestor = tmp / "shared"
            group_writable_ancestor.mkdir()
            (group_writable_ancestor / "work").mkdir(mode=0o700)
            os.chmod(group_writable_ancestor, 0o770)
            with self.assertRaises(h.SafetyError):
                h.create_pinned_run_dir(group_writable_ancestor / "work")
            os.chmod(group_writable_ancestor, 0o700)

            pinned = h.create_pinned_run_dir(work)
            data = pinned.path / "srv-data"
            h.mkdir_confined(data, pinned)
            sp = h.ServerProcess(pathlib.Path("/bin/true"), data, pinned.path, "swap", [], pinned_root=pinned)
            sp.argv = [sys.executable, "-c", "import time; time.sleep(30)"]
            # Swap: rename the pinned run dir away and plant a decoy (with a decoy data dir) at its pathname.
            real = tmp / "moved-real-run-dir"
            os.rename(pinned.path, real)
            decoy = pinned.path
            (decoy / "srv-data").mkdir(parents=True)
            with self.assertRaises(h.SafetyError):
                sp.start()
            self.assertIsNone(sp.proc, "no server may launch with a swapped --data-dir pathname")
            # Log (re)creation and ledger writes stay inside the pinned inode, never the decoy.
            sp._open_log()
            sp._log_fh.write(b"server-log\n")
            sp._close_log()
            led = h.OracleLedger(pinned.path / "swap-ledger.jsonl", pinned)
            led.record_event("probe")
            led.close()
            self.assertEqual(sorted(x.name for x in decoy.iterdir()), ["srv-data"])
            self.assertEqual(list((decoy / "srv-data").iterdir()), [])
            self.assertEqual((real / "swap-server.log").read_bytes(), b"server-log\n")
            self.assertTrue((real / "swap-ledger.jsonl").is_file())
            self.assertEqual(sp.raw_log(), "server-log\n")
        finally:
            if sp is not None:
                sp.cleanup()
            if pinned is not None:
                pinned.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r3_9_dir_fsync_eio_after_replace_leaves_no_report(self) -> None:
        """R3 P1-9: EIO from the directory fsync after os.replace retracts the just-published report."""
        import errno as _errno
        import stat as _stat

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-eio-"))
        try:
            rep_path = tmp / "report.json"
            real_fsync = os.fsync

            def _dir_eio(fd: int) -> None:
                if _stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError(_errno.EIO, "Input/output error")
                real_fsync(fd)

            with mock.patch("os.fsync", side_effect=_dir_eio):
                with self.assertRaises(OSError):
                    h.write_report(rep_path, {"outcome": "prep-pass", "passed": True})
            self.assertFalse(rep_path.exists(), "a non-durable publication must be retracted")
            self.assertEqual(list(tmp.iterdir()), [], "no temp files left behind")
            ident = h.write_report(rep_path, {"outcome": "prep-pass"})
            st = rep_path.stat()
            self.assertEqual(ident, (st.st_dev, st.st_ino))
            other = tmp / "other.json"
            other.write_text("{}")
            os.replace(other, rep_path)
            self.assertFalse(h.retract_report(rep_path, ident), "never retract a file this run did not publish")
            self.assertTrue(rep_path.exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r4_4_unreadable_proc_stat_never_forgets_owned_process(self) -> None:
        """R4 P1-4: EACCES on /proc/<pid>/stat is UNKNOWN (kept as survivor), only ENOENT/ESRCH means dead."""
        import errno as _errno

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-eacces-"))
        victim = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(0.1)
            info = h.proc_stat_info(victim.pid)
            self.assertIsNotNone(info)
            start = (info if info is not None else ("", 0, 0, 0, 0))[4]
            real_read = h._read_proc_stat

            def _eacces(pid: int) -> str:
                if pid == victim.pid:
                    raise PermissionError(_errno.EACCES, "Permission denied")
                return real_read(pid)

            sp = h.ServerProcess(pathlib.Path("/bin/true"), tmp / "data", tmp, "eacces", [])
            sp.owned_procs[victim.pid] = start
            with mock.patch.object(h, "_read_proc_stat", side_effect=_eacces):
                with self.assertRaises(h.ProcStateUnknown):
                    h.proc_stat_lookup(victim.pid)
                self.assertEqual(sp.snapshot_owned_descendants(), [(victim.pid, start)])
                self.assertIn(victim.pid, sp.owned_procs, "recorded identity must survive EACCES")
                self.assertEqual(h.kill_owned_pids([(victim.pid, start)], wait=0.2), [victim.pid])
                self.assertEqual(sp.cleanup(), [victim.pid], "cleanup must fail explicitly, never report []")
            self.assertIsNone(victim.poll(), "an identity that could not be verified is never signalled")
            # ENOENT (reaped) still retires the record.
            done = subprocess.Popen([sys.executable, "-c", "pass"])
            done.wait(timeout=30)
            sp.owned_procs[done.pid] = 1
            self.assertIsNone(h.proc_stat_lookup(done.pid))
            sp.snapshot_owned_descendants()
            self.assertNotIn(done.pid, sp.owned_procs)
            # Readable again: the survivor is killed and accounted for.
            self.assertEqual(sp.cleanup(), [])
            self.assertEqual(victim.wait(timeout=10), -signal.SIGKILL)
        finally:
            if victim.poll() is None:
                victim.kill()
                victim.wait(timeout=5)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r5_1_unreadable_pid_never_confers_ancestry(self) -> None:
        """R5 P1-1: an unreadable recorded PID stays a survivor but its (possibly reused) children are never owned."""
        import errno as _errno

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-unkanc-"))
        parent = subprocess.Popen(
            [sys.executable, "-c",
             "import subprocess, sys, time; "
             "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
             "print(c.pid, flush=True); time.sleep(60)"],
            start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        child = 0
        try:
            out = parent.stdout.readline() if parent.stdout is not None else ""
            child = int(out.strip())
            pinfo = h.proc_stat_info(parent.pid)
            cinfo = h.proc_stat_info(child)
            self.assertIsNotNone(pinfo)
            self.assertIsNotNone(cinfo)
            self.assertEqual((cinfo or ("", 0))[1], parent.pid, "child's PPID is the unreadable PID")
            pstart = (pinfo or ("", 0, 0, 0, 0))[4]
            real_read = h._read_proc_stat

            def _eacces(pid: int) -> str:
                if pid == parent.pid:
                    raise PermissionError(_errno.EACCES, "Permission denied")
                return real_read(pid)

            sp = h.ServerProcess(pathlib.Path("/bin/true"), tmp / "data", tmp, "unkanc", [])
            # A recorded identity whose PID is now unreadable (it may have been reused).
            sp.owned_procs[parent.pid] = pstart
            with mock.patch.object(h, "_read_proc_stat", side_effect=_eacces):
                snap = sp.snapshot_owned_descendants()
                self.assertEqual(snap, [(parent.pid, pstart)], "unresolved survivor is reported, nothing more")
                self.assertNotIn(child, [p for p, _ in snap], "children of an UNVERIFIED pid are never owned")
                self.assertNotIn(child, sp.owned_procs)
                self.assertEqual(sp.cleanup(), [parent.pid])
            cinfo2 = h.proc_stat_info(child)
            self.assertIsNotNone(cinfo2, "an unrelated child of an unverifiable PID must never be SIGKILLed")
            self.assertNotEqual((cinfo2 or ("Z",))[0], "Z")
        finally:
            h.kill_pids([p for p in (child, parent.pid) if p])
            parent.wait(timeout=10)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r5_2_unreaped_direct_child_without_identity_is_survivor(self) -> None:
        """R5 P1-2: pidfd_open AND /proc stat failed at launch + wait timeout: the direct child is still reported."""
        import errno as _errno

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-noident-"))
        sps: list[Any] = []
        try:
            for unkillable in (True, False):
                sp = h.ServerProcess(pathlib.Path("/bin/true"), tmp / "data", tmp, f"noident-{unkillable}", [])
                sp.argv = [sys.executable, "-c", "import time; time.sleep(60)"]
                sps.append(sp)
                with mock.patch("os.pidfd_open", side_effect=OSError(_errno.EPERM, "denied")), \
                        mock.patch.object(h, "proc_stat_info", return_value=None):
                    sp.start()
                proc = sp.proc
                self.assertIsNotNone(proc)
                self.assertIsNone(sp._proc_pidfd)
                self.assertIsNone(sp._proc_starttime)
                self.assertEqual(sp.owned_procs, {})
                with mock.patch.object(h, "_proc_has_owner_token", return_value=False):
                    if unkillable:
                        # SIGKILL never takes effect (e.g. stuck in D state) and the wait times out.
                        with mock.patch.object(proc, "kill"), \
                                mock.patch.object(proc, "wait", side_effect=subprocess.TimeoutExpired("x", 30)):
                            self.assertEqual(sp.cleanup(), [proc.pid], "an unreaped direct child is ALWAYS a survivor")
                        self.assertIsNone(proc.poll())
                    else:
                        # Control: the unreaped direct child is still killed (PID cannot be recycled) and reaped.
                        self.assertEqual(sp.cleanup(), [])
                        self.assertEqual(proc.returncode, -signal.SIGKILL)
        finally:
            for sp in sps:
                if sp.proc is not None and sp.proc.poll() is None:
                    sp.proc.kill()
                    sp.proc.wait(timeout=10)
                sp._close_log()
            shutil.rmtree(tmp, ignore_errors=True)

    def _kubeconfig(self, root: pathlib.Path, cert: bytes, key: bytes, ca: bytes = b"CA") -> pathlib.Path:
        import base64 as _b64

        kc = root / "admin.kubeconfig"
        kc.write_text(
            "clusters:\n- cluster:\n    server: https://127.0.0.1:6443\n"
            f"    certificate-authority-data: {_b64.b64encode(ca).decode()}\n"
            f"users:\n- user:\n    client-certificate-data: {_b64.b64encode(cert).decode()}\n"
            f"    client-key-data: {_b64.b64encode(key).decode()}\n"
        )
        return kc

    def test_r4_5_tls_files_fresh_exclusive_verified_and_loaded_via_pinned_fds(self) -> None:
        """R4 P1-5: no O_TRUNC onto existing entries, FD mount checked BEFORE writing, OpenSSL reads pinned FDs."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-tls-"))
        pinned: Any = None
        try:
            work = tmp / "work"
            work.mkdir(mode=0o700)
            pinned = h.create_pinned_run_dir(work)
            kc = self._kubeconfig(pinned.path, b"CERT-REAL", b"KEY-REAL")
            tls = pinned.path / "t-tls"
            # (1) OpenSSL loads the verified FDs: a decoy swapped in at the pathname is never read.
            seen: dict[str, Any] = {}

            class _Ctx:
                def load_cert_chain(self, certfile: str, keyfile: str) -> None:
                    for d in tls.iterdir():
                        for name in ("client.crt", "client.key"):
                            (d / name).unlink()
                            (d / name).write_text("DECOY")
                    seen["paths"] = (certfile, keyfile)
                    with open(certfile, "rb") as c, open(keyfile, "rb") as k:
                        seen["cert"], seen["key"] = c.read(), k.read()

            with mock.patch.object(h.ssl, "create_default_context", return_value=_Ctx()):
                h.KubeClient(kc, tls, pinned)
            self.assertEqual((seen["cert"], seen["key"]), (b"CERT-REAL", b"KEY-REAL"))
            self.assertTrue(all(x.startswith("/proc/self/fd/") for x in seen["paths"]), seen["paths"])
            self.assertEqual(list(tls.iterdir()), [], "credential files are removed once loaded")
            # (2) A pre-existing (hard-linked) entry is never opened with O_TRUNC.
            victim = pinned.path / "precious.key"
            victim.write_text("PRECIOUS")
            real_mkdir = os.mkdir

            def _plant(path: Any, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
                real_mkdir(path, mode, dir_fd=dir_fd)
                if str(path).startswith("c-"):
                    nfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
                    try:
                        os.link(str(victim), "client.key", dst_dir_fd=nfd)
                    finally:
                        os.close(nfd)

            with mock.patch("os.mkdir", side_effect=_plant), mock.patch.object(h.ssl, "create_default_context", return_value=_Ctx()):
                with self.assertRaises(h.SafetyError):
                    h.KubeClient(kc, tls, pinned)
            self.assertEqual(victim.read_text(), "PRECIOUS", "pre-existing file must never be truncated")
            # (3) The opened FD's mount id is verified BEFORE a single byte is written.
            real_mnt = h.fd_mount_id

            def _foreign_key_mount(fd: int) -> int:
                if os.readlink(f"/proc/self/fd/{fd}").endswith("/client.key"):
                    return real_mnt(fd) + 1
                return real_mnt(fd)

            with mock.patch.object(h, "fd_mount_id", side_effect=_foreign_key_mount):
                with self.assertRaises(h.SafetyError):
                    h.KubeClient(kc, tls, pinned)
            leaked = [f for f in pinned.path.rglob("*") if f.is_file() and b"KEY-REAL" in f.read_bytes()]
            self.assertEqual(leaked, [], "no key bytes may be written to a rejected file")
        finally:
            if pinned is not None:
                pinned.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r4_6_server_data_dir_pinned_before_and_after_launch(self) -> None:
        """R4 P1-6: a swapped --data-dir is refused before launch; the server must hold the pinned inode after."""
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-datapin-"))
        pinned: Any = None
        sps: list[Any] = []
        try:
            work = tmp / "work"
            work.mkdir(mode=0o700)
            pinned = h.create_pinned_run_dir(work)

            def server(label: str, argv: list[str]) -> Any:
                data = pinned.path / f"{label}-data"
                sp = h.ServerProcess(
                    pathlib.Path("/bin/true"), data, pinned.path, label, [],
                    pinned_root=pinned, data_pin=h.pin_data_dir(data, pinned),
                )
                sp.argv = argv
                sps.append(sp)
                return sp

            # (1) Same name, different directory (inside the untouched run dir): refused before launch.
            sp = server("swap", [sys.executable, "-c", "import time; time.sleep(30)"])
            os.rename(sp.data_dir, pinned.path / "moved-data")
            sp.data_dir.mkdir(mode=0o700)
            with self.assertRaises(h.SafetyError):
                sp.start()
            self.assertIsNone(sp.proc, "no server may launch on a swapped --data-dir")
            # (1b) Ctx.server() retains the creation-time pin for every later launch/restart.
            import argparse as _argparse

            ctx = h.Ctx(_argparse.Namespace(server_arg=[]), pathlib.Path("/bin/true"), pinned.path, pinned, [], {})
            csp = ctx.server("ctx", pinned.path / "ctx-data")
            sps.append(csp)
            self.assertIsNotNone(csp.data_pin)
            csp.argv = [sys.executable, "-c", "import time; time.sleep(30)"]
            os.rename(csp.data_dir, pinned.path / "moved-ctx-data")
            csp.data_dir.mkdir(mode=0o700)
            with self.assertRaises(h.SafetyError):
                csp.start()
            self.assertIsNone(csp.proc)
            # (2) Post-launch: a server that opened some OTHER directory is refused.
            decoy = tmp / "decoy"
            script = (
                "import os, pathlib, sys, time\n"
                "d, decoy = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
                "(decoy / 'store' / 'wal').mkdir(parents=True, exist_ok=True)\n"
                "fd = os.open(decoy / 'store' / 'wal', os.O_RDONLY)\n"
                "(d / 'admin.kubeconfig').write_text('x')\n"
                "time.sleep(30)\n"
            )
            sp2 = server("decoy", [sys.executable, "-c", script, "<data>", str(decoy)])
            sp2.argv[3] = str(sp2.data_dir)
            sp2.start()
            with self.assertRaises(h.SafetyError):
                sp2.wait_ready(3.0)
            # (3) Control: a server holding the pinned WAL directory passes the post-launch check.
            good = script.replace("decoy / 'store' / 'wal'", "d / 'store' / 'wal'")
            sp3 = server("good", [sys.executable, "-c", good, "<data>", str(decoy)])
            sp3.argv[3] = str(sp3.data_dir)
            sp3.start()
            self.assertEqual(sp3.wait_ready(2.0), ("timeout", None))
            self.assertTrue(sp3._server_opened_pinned_data_dir())
        finally:
            for sp in sps:
                sp.cleanup()
                sp.release_data_pin()
            if pinned is not None:
                pinned.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_r4_2_failed_publication_rollback_is_explicit(self) -> None:
        """R4 P1-2: dir-fsync EIO + EROFS unlink -> overwritten in place; total rollback failure is reported."""
        import errno as _errno
        import stat as _stat

        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-rollback-"))
        try:
            rep_path = tmp / "report.json"
            real_fsync, real_unlink, real_ftruncate = os.fsync, os.unlink, os.ftruncate

            def _dir_eio(fd: int) -> None:
                if _stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError(_errno.EIO, "Input/output error")
                real_fsync(fd)

            def _erofs_unlink(path: Any, *a: Any, **kw: Any) -> None:
                if str(path) == "report.json":
                    raise OSError(_errno.EROFS, "Read-only file system")
                real_unlink(path, *a, **kw)

            passing = {"outcome": "prep-pass", "passed": True}
            # (1) Astra's exact case: rollback unlink fails -> the inode is overwritten with a FAIL stub.
            with mock.patch("os.fsync", side_effect=_dir_eio), mock.patch("os.unlink", side_effect=_erofs_unlink):
                with self.assertRaises(h.ReportPublicationError) as cm:
                    h.write_report(rep_path, passing)
            self.assertEqual(cm.exception.rollback, h.ROLLBACK_OVERWRITTEN)
            self.assertTrue(any("unlink" in e for e in cm.exception.rollback_errors))
            st = rep_path.stat()
            self.assertEqual(cm.exception.published, (st.st_dev, st.st_ino))
            self.assertEqual(json.loads(rep_path.read_text())["outcome"], "FAIL")
            rep_path.unlink()
            # (2) Overwrite AND unlink both fail (EROFS): reported as a failed rollback, never dropped.
            with mock.patch("os.fsync", side_effect=_dir_eio), mock.patch("os.unlink", side_effect=_erofs_unlink), \
                    mock.patch("os.ftruncate", side_effect=OSError(_errno.EROFS, "Read-only file system")):
                with self.assertRaises(h.ReportPublicationError) as cm2:
                    h.write_report(rep_path, passing)
            self.assertEqual(cm2.exception.rollback, h.ROLLBACK_FAILED)
            self.assertTrue(cm2.exception.rollback_failed)
            self.assertEqual(len(cm2.exception.rollback_errors), 2)
            self.assertEqual(json.loads(rep_path.read_text())["outcome"], "prep-pass")
            rep_path.unlink()
            # (3) A non-passing report is left in place (it supersedes any pass), never unlinked.
            with mock.patch("os.fsync", side_effect=_dir_eio):
                with self.assertRaises(h.ReportPublicationError) as cm3:
                    h.write_report(rep_path, {"outcome": "FAIL", "passed": False})
            self.assertEqual(cm3.exception.rollback, h.ROLLBACK_NOT_NEEDED)
            self.assertEqual(json.loads(rep_path.read_text())["outcome"], "FAIL")
            self.assertEqual(real_ftruncate, os.ftruncate)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_redaction_and_structured_errors(self) -> None:
        """P1-14: redact sensitive flags, tokens, PEMs, kubeconfig paths, and Secret error bodies."""
        argv = [
            "rustkube-server-single", "--wal-fdatasync", "--keys-per-writer", "4",
            "--bootstrap-token=boot-secret-9999", "--token", "tok-secret-8888",
            "--kubeconfig=/etc/rk/admin.kubeconfig", "--tls-key=/etc/rk/server.key",
        ]
        red = h.redact_argv(argv)
        self.assertEqual(red, [
            "rustkube-server-single", "--wal-fdatasync", "--keys-per-writer", "4",
            "--bootstrap-token=<REDACTED>", "--token", "<REDACTED>",
            "--kubeconfig=<REDACTED>", "--tls-key=<REDACTED>",
        ])
        vals = h.extract_sensitive_values(argv)
        self.assertIn("boot-secret-9999", vals)
        self.assertIn("tok-secret-8888", vals)
        raw_log = (
            "cmd --bootstrap-token=boot-secret-9999 Authorization: Bearer abcdef123456\n"
            "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADAN\n-----END PRIVATE KEY-----\n"
            "client-key-data: c2VjcmV0\npath /var/tmp/admin.kubeconfig"
        )
        scrubbed = h.redact_text(raw_log, vals)
        for leak in ("boot-secret-9999", "abcdef123456", "MIIEvAIBADAN", "c2VjcmV0", "admin.kubeconfig"):
            self.assertNotIn(leak, scrubbed)
        # API error summary never dumps Secret data
        summary = h.api_error_summary(422, {"kind": "Status", "reason": "Invalid", "code": 422, "message": "bad token tok-secret-8888", "data": {"pw": "c2VjcmV0"}}, vals)
        self.assertNotIn("data", summary)
        self.assertNotIn("tok-secret-8888", json.dumps(summary))

    def test_cli_refuses_volatile_and_bad_input_before_starting_anything(self) -> None:
        with fake_env() as env:
            for extra, needle in (
                (["--allow-volatile-wal"], "allow-volatile-wal"),
                (["--ephemeral"], "allow-volatile-wal"),
                (["--server-arg=--allow-volatile-wal"], "durable WAL"),
                (["--kill-cycles", "0"], "kill-cycles"),
            ):
                code, rep = env.run(extra)
                self.assertEqual(code, h.EXIT_REFUSED, extra)
                self.assertIn(needle, rep["error"], extra)
            code, rep = env.run([], fs="tmpfs")
            self.assertEqual(code, h.EXIT_REFUSED, diag(rep))
            self.assertIn("volatile filesystem", rep["error"])
            self.assertEqual(env.argvs(), [], "no server may start on refusal")
            self.assertFalse(rep["passed"])
            self.assertTrue(env.report.is_file())
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-nobin-"))
        try:
            code, rep = h.run(["--bin-dir", str(tmp), "--work-dir", str(tmp)], fs_type_of=lambda _p: "ext4")
            self.assertEqual(code, h.EXIT_REFUSED, diag(rep))
            self.assertIn("not an executable", rep["error"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_no_bare_asserts_and_optimize_safe(self) -> None:
        tree = ast.parse(HARNESS_PATH.read_text())
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])
        for flag in ("-O", "-OO"):
            out = subprocess.run(
                [sys.executable, flag, "-c",
                 "import importlib.util,sys;s=importlib.util.spec_from_file_location('m',sys.argv[1]);m=importlib.util.module_from_spec(s);"
                 "sys.modules['m']=m;s.loader.exec_module(m);a=m.build_parser().parse_args(['--bin-dir','b','--work-dir','w']);"
                 "print(m.crc32c(b'123456789'), a.kill_cycles, m.build_parser().description)", str(HARNESS_PATH)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(out.stdout.split()[:2], [str(0xE3069283), "10"])


# ---------------------------------------------------------------------------
# End-to-end against the fake server (real processes, signals, mTLS, WAL files)
# ---------------------------------------------------------------------------


def scen(rep: dict[str, Any], name: str) -> dict[str, Any]:
    if name not in rep.get("scenarios", {}):
        raise AssertionError(f"scenario {name} did not complete: {diag(rep)}")
    return rep["scenarios"][name]


def diag(rep: dict[str, Any]) -> str:
    return json.dumps({"error": rep.get("error"), "traceback": rep.get("traceback"), "failures": {k: v.get("failures") for k, v in rep.get("scenarios", {}).items()}})[:3000]


class TestEndToEndFake(unittest.TestCase):
    def assertClean(self, env: FakeEnv) -> None:
        self.assertEqual(env.leftovers(), [], "no child process may outlive the harness")
        left = list(env.work_dir.iterdir())
        if not left:
            return
        # A FAILED run keeps exactly its own run dir (ledger + logs) for post-mortem; a passing run never does.
        disk = json.loads(env.report.read_text()) if env.report.exists() else {}
        self.assertNotIn(disk.get("outcome"), ("PASS", "prep-pass"), f"passing run left {left}")
        self.assertEqual(left, [pathlib.Path(disk.get("run_dir", "<none>"))], "only the failed run's preserved run dir may remain")

    def test_all_scenarios_pass(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--kill-cycles", "3"])
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            self.assertTrue(rep["passed"])
            # P1-1: partial/prep run (<1000 kills + --fake-runtime) MUST report prep-pass and counts_for_gate=False
            self.assertEqual(rep["outcome"], "prep-pass")
            self.assertFalse(rep["counts_for_gate"])
            self.assertIn("kill-cycles-below-target", rep["gate_gaps"])
            self.assertIn("fake-runtime-uncovered-criteria", rep["gate_gaps"])
            disk_rep = json.loads(env.report.read_text())
            self.assertEqual((disk_rep["passed"], disk_rep["outcome"], disk_rep["counts_for_gate"]), (True, "prep-pass", False))
            self.assertEqual(oct(env.report.stat().st_mode & 0o777), "0o600")
            sc = rep["scenarios"]
            self.assertEqual(list(sc), list(h.SCENARIOS))
            k = sc["kill"]
            self.assertEqual(k["kill_cycles"], 3)
            # R5 P1-5/P1-6: only writes provably in transport at SIGKILL and aborted after it
            # count (finalized post-join), so an individual fake kill may be scored idle.
            self.assertGreaterEqual(k["kills_under_write_load"], 1)
            self.assertEqual(k["kills_under_write_load"] + k["idle_kills"], 3)
            self.assertEqual(k["lost_acknowledged_writes"], 0)
            self.assertEqual(k["durability_violations"], 0)
            self.assertGreaterEqual(k["total_acks"], 3 * 8)
            for kind in h.KINDS:
                self.assertGreater(k["acks_by_kind"][kind], 0, f"missing acks for {kind}")
            self.assertTrue(all(
                c["exit_status"] == -signal.SIGKILL and c["wal_lock_free"] and not c["orphan_pids"]
                and c["kill_mode"] == ("under-write-load" if c["inflight_at_kill"] > 0 else "idle")
                for c in k["cycles"]
            ))
            self.assertEqual(sc["watch"]["sigterm_exit_status"], 0)
            self.assertTrue(sc["watch"]["crud_ok"])
            self.assertEqual(sc["torn-tail"]["injection"]["detected_as"], "bad-crc")
            self.assertEqual(sc["torn-tail"]["restart"], "ready")
            self.assertEqual(sc["torn-tail"]["followup_restart"], "ready")
            self.assertEqual(sc["torn-tail"]["followup_sigterm_exit_status"], 0)
            self.assertTrue(sc["torn-tail"]["recovery_verified"])
            self.assertEqual(sc["midfile"]["verdict"], "refused-startup")
            self.assertTrue(sc["midfile"]["disk_untouched"])
            self.assertFalse(sc["midfile"]["recovery_verified"])
            self.assertEqual(sc["midfile"]["readback_status"], "not-applicable-refused")
            self.assertEqual(rep["server_identity"]["gitCommit"], "rustkube")
            ec = rep["exit_criteria"]
            # Injected crashes = kills under write load (an individual fake kill may be idle, above) + torn-tail + midfile.
            self.assertEqual(
                (ec["no_acknowledged_write_lost"], ec["injected_crashes"], ec["target_met"]),
                (True, k["kills_under_write_load"] + 2, False),
            )
            argvs = env.argvs()
            self.assertGreaterEqual(len(argvs), 3 + 1 + 3 + 3)
            for argv in argvs:
                self.assertIn("--wal-fdatasync", argv)
                self.assertFalse(set(argv) & set(h.FORBIDDEN_SERVER_FLAGS))
            self.assertClean(env)

    def test_one_dropped_acknowledged_write_fails(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill"], {"drop_key_on_restart": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            k = scen(rep, "kill")
            self.assertGreaterEqual(k["lost_acknowledged_writes"], 1)
            self.assertTrue(any(" lost " in f for f in k["failures"]), k["failures"])
            self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"])
            self.assertClean(env)

    def test_rv_regression_fails(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill"], {"rv_regress": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            # Fail fast: whichever regression is seen FIRST (a recovered key's RV, or the list RV) aborts the run.
            self.assertIn(rep["first_violation"]["verdict"], (h.VERDICT_RV_REGRESSION, "list-rv-regression"))
            self.assertTrue(any(
                "list RV regressed" in f or f" {h.VERDICT_RV_REGRESSION} " in f for f in scen(rep, "kill")["failures"]
            ))
            self.assertClean(env)

    def test_corrupted_content_and_uid_fail(self) -> None:
        for fault, needle in (("corrupt_content", h.VERDICT_CONTENT), ("uid_change", h.VERDICT_UID)):
            with fake_env() as env:
                code, rep = env.run(["--scenarios", "kill"], {fault: True})
                self.assertEqual(code, h.EXIT_FAIL, (fault, diag(rep)))
                self.assertTrue(any(needle in f for f in scen(rep, "kill")["failures"]), (fault, scen(rep, "kill")["failures"]))
                # P1-2: content/UID corruption MUST set no_acknowledged_write_lost=False
                self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"], fault)
                self.assertFalse(scen(rep, "kill")["recovery_verified"], fault)
                self.assertGreaterEqual(scen(rep, "kill")["durability_violations"], 1, fault)
                self.assertClean(env)

    def test_midfile_only_refusal_does_not_claim_no_write_lost(self) -> None:
        """P1-2: midfile-only refused-startup performs no read-back -> no_acknowledged_write_lost=False."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"])
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            self.assertEqual(rep["outcome"], "prep-pass")
            self.assertFalse(rep["counts_for_gate"])
            m = scen(rep, "midfile")
            self.assertEqual(m["verdict"], "refused-startup")
            self.assertFalse(m["recovery_verified"])
            self.assertEqual(m["readback_status"], "not-applicable-refused")
            self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"])
            self.assertEqual(rep["exit_criteria"]["no_acknowledged_write_lost_status"], "not-applicable-refused")
            self.assertClean(env)

    def test_missing_resource_kind_acks_fails(self) -> None:
        """P1-3: 0 acks on any of the 4 resource kinds must fail scenario_kill."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill", "--kill-cycles", "1"], {"reject_kind": "Lease"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            k = scen(rep, "kill")
            self.assertEqual(k["acks_by_kind"]["Lease"], 0)
            self.assertTrue(any("Lease" in f for f in k["failures"]), k["failures"])
            self.assertClean(env)

    def test_put_uid_change_and_nonincreasing_rv_rejected(self) -> None:
        """P1-6: PUT returning mutated UID or non-increasing RV fails before updating oracle ledger."""
        for fault, expected_v in (("put_uid_change", "ack-uid-mismatch"), ("put_rv_same", "ack-rv-nonincreasing")):
            with fake_env() as env:
                code, rep = env.run(["--scenarios", "kill", "--kill-cycles", "1", "--min-acks-per-cycle", "8"], {fault: True})
                self.assertEqual(code, h.EXIT_FAIL, (fault, diag(rep)))
                k = scen(rep, "kill")
                self.assertTrue(any(expected_v in f for f in k["failures"]), (fault, k["failures"]))
                self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"], fault)
                self.assertClean(env)

    def test_watch_resume_empty_fails_and_streamed_probe_passes(self) -> None:
        """P1-7: pre-crash cursor captured before SIGKILL; empty resumed watch fails, ordered probe replay passes."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill,watch", "--kill-cycles", "1"], {"watch_resume_empty": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            w = scen(rep, "watch")
            self.assertEqual(w["resume"]["outcome"], "empty-stream")
            self.assertTrue(any("streamed 0 events" in f for f in w["failures"]), w["failures"])
            self.assertClean(env)
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill,watch", "--kill-cycles", "1"], {"watch_resume_stream": True})
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            k = scen(rep, "kill")
            w = scen(rep, "watch")
            self.assertGreater(k["precrash_watch_rv"], 0)
            self.assertLess(k["precrash_watch_rv"], k["final_recovery"]["list_rv"])
            self.assertEqual(w["resume"]["from_rv"], k["precrash_watch_rv"])
            self.assertEqual(w["resume"]["outcome"], "streamed")
            self.assertGreaterEqual(w["resume"]["events"], 3)
            self.assertClean(env)

    def test_midfile_arbitrary_crash_signal_and_modified_inventory_fail(self) -> None:
        """P1-8: reject non-WAL exit 42, signal death, and any store/WAL inventory change on refusal."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "arbitrary_exit"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertEqual(scen(rep, "midfile")["verdict"], "not-ready-non-wal-refusal-exit-42")
            self.assertClean(env)
        with fake_env() as env:
            # R2-7: "WAL CRC32C enabled" + HTTPS bind failure MUST be rejected as non-wal-refusal
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "crc_banner_bind_fail"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertEqual(scen(rep, "midfile")["verdict"], "not-ready-non-wal-refusal-exit-1")
            self.assertClean(env)
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "signal_death"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertIn("signal-death-", scen(rep, "midfile")["verdict"])
            self.assertClean(env)
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "touch_other_file"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            m = scen(rep, "midfile")
            self.assertFalse(m["disk_untouched"])
            self.assertIn("checkpoint.tmp", m["inventory_diff"]["added"])
            self.assertClean(env)

    def test_r3_7_wal_warning_then_unrelated_fatal_is_not_a_wal_refusal(self) -> None:
        """R3 P1-7 E2E: WARN about a corrupt WAL backup + `FATAL configuration file missing` fails midfile."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "wal_warn_then_config_fatal"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            m = scen(rep, "midfile")
            self.assertEqual(m["verdict"], "not-ready-non-wal-refusal-exit-1")
            self.assertEqual(m["refusal_reason"], "non-wal-refusal-exit-1")
            self.assertClean(env)

    def test_midfile_non_sigkill_batch_exit_fails(self) -> None:
        """R2-8: non-SIGKILL exit on EITHER Batch A or Batch B crash step MUST fail scenario_midfile."""
        orig_wait = h.ServerProcess.wait_exit
        for bad_call_idx, label, fake_rc in ((1, "midfile batch A", 0), (2, "midfile batch B", 1)):
            calls = [0]

            def _wait_exit_override(
                self_sp: Any, timeout: float = 60.0, _idx: int = bad_call_idx, _rc: int = fake_rc
            ) -> int:
                calls[0] += 1
                real_rc = orig_wait(self_sp, timeout=timeout)
                return _rc if calls[0] == _idx else real_rc

            with fake_env() as env, mock.patch.object(h.ServerProcess, "wait_exit", _wait_exit_override):
                code, rep = env.run(["--scenarios", "midfile"])
                self.assertEqual(code, h.EXIT_FAIL, (label, diag(rep)))
                m = scen(rep, "midfile")
                self.assertFalse(m["passed"], label)
                self.assertTrue(
                    any(label in f and "expected -SIGKILL" in f for f in m["failures"]),
                    (label, m["failures"]),
                )
                self.assertClean(env)

    def test_post_empty_201_followed_by_404_fails(self) -> None:
        """R2-5 E2E: HTTP 201 empty body followed by 404 MUST fail with writer protocol violation."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill", "--kill-cycles", "1"], {"post_empty_201": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            k = scen(rep, "kill")
            self.assertTrue(any("ack-malformed-body" in f for f in k["failures"]), k["failures"])
            self.assertGreater(k["durability_violations"], 0)
            self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"])
            self.assertClean(env)

    def test_standalone_watch_performs_crash_and_resume_check(self) -> None:
        """R2-9: standalone --scenarios watch establishes its own crash-and-resume cycle and never skips resume."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "watch"])
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            w = scen(rep, "watch")
            self.assertTrue(w["standalone_crash_recovery"])
            self.assertEqual(w["precrash_kill_exit_status"], -signal.SIGKILL)
            self.assertGreater(w["resume"]["from_rv"], 0)
            self.assertEqual(w["resume"]["outcome"], "expired-410")
            self.assertClean(env)
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "watch"], {"watch_resume_empty": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            w = scen(rep, "watch")
            self.assertGreater(w["resume"]["from_rv"], 0)
            self.assertEqual(w["resume"]["outcome"], "empty-stream")
            self.assertClean(env)
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "watch"], {"watch_resume_stream": True})
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            w = scen(rep, "watch")
            self.assertGreater(w["resume"]["from_rv"], 0)
            self.assertEqual(w["resume"]["outcome"], "streamed")
            self.assertGreaterEqual(w["resume"]["history_required"], 1)
            self.assertClean(env)

    def test_r3_8_standalone_watch_dropping_precrash_history_fails(self) -> None:
        """R3 P1-8: HTTP 200 resume streaming only post-restart events (pre-crash update dropped) MUST fail."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "watch"], {"watch_resume_drop_history": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            w = scen(rep, "watch")
            self.assertEqual(w["resume"]["outcome"], "streamed-missing-history")
            self.assertGreaterEqual(w["resume"]["history_required"], 1)
            self.assertTrue(any("skipped" in f and "pre-crash" in f for f in w["failures"]), w["failures"])
            self.assertClean(env)
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill,watch", "--kill-cycles", "1"], {"watch_resume_drop_history": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertEqual(scen(rep, "watch")["resume"]["outcome"], "streamed-missing-history")
            # R4 P1-9: combined kill,watch always has >= 1 required pre-crash update.
            self.assertGreaterEqual(scen(rep, "watch")["resume"]["history_required"], 1)
            self.assertClean(env)

    def test_sigterm_during_teardown_kills_and_reaps_server(self) -> None:
        """R2-2: SIGTERM arriving during teardown MUST stay deferred until all owned servers are killed/reaped."""
        with fake_env() as env:
            ready_file = env.root / "teardown-entered.txt"
            driver = (
                "import importlib.util, os, pathlib, sys, time\n"
                "spec = importlib.util.spec_from_file_location('h', sys.argv[1])\n"
                "h = importlib.util.module_from_spec(spec); sys.modules['h'] = h; spec.loader.exec_module(h)\n"
                "ready = pathlib.Path(sys.argv[2])\n"
                "orig_cleanup = h.ServerProcess.cleanup\n"
                "def hook_cleanup(self):\n"
                "    pid = self.proc.pid if self.proc else 0\n"
                "    tmp = ready.with_suffix('.tmp')\n"
                "    tmp.write_text(str(pid))\n"
                "    os.replace(tmp, ready)\n"
                "    time.sleep(0.8)\n"
                "    return orig_cleanup(self)\n"
                "def run_server_then_exit(ctx):\n"
                "    s = ctx.server('td', ctx.run_dir / 'td-data')\n"
                "    s.start()\n"
                "    s.require_ready(60)\n"
                "    return {'passed': True}\n"
                "h.ServerProcess.cleanup = hook_cleanup\n"
                "h.SCENARIO_FUNCS['watch'] = run_server_then_exit\n"
                "code, rep = h.run(sys.argv[3:], fs_type_of=lambda _p: 'ext4')\n"
                "sys.exit(code)\n"
            )
            sub_env = {
                **os.environ,
                "FAKE_RK_FAULTS": "{}",
                "FAKE_RK_ARGV_LOG": str(env.argv_log),
                "CRASH_POWERLOSS_HARNESS": str(HARNESS_PATH),
            }
            proc = subprocess.Popen(
                [
                    sys.executable, "-c", driver, str(HARNESS_PATH), str(ready_file),
                    "--bin-dir", str(env.bin_dir), "--work-dir", str(env.work_dir),
                    "--report-out", str(env.report), "--scenarios", "watch",
                ],
                env=sub_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 30.0
                while time.monotonic() < deadline and not ready_file.is_file():
                    if proc.poll() is not None:
                        _out, err = proc.communicate(timeout=5)
                        self.fail(f"harness exited early (rc={proc.returncode}): {err}")
                    time.sleep(0.02)
                self.assertTrue(ready_file.is_file(), "harness never reached teardown")
                server_pid = int(ready_file.read_text().strip())
                self.assertGreater(server_pid, 0)
                # Send SIGTERM right while harness is inside teardown BEFORE cleanup kills the server.
                os.kill(proc.pid, signal.SIGTERM)
                _out, err = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, h.EXIT_FAIL, f"expected clean EXIT_FAIL, got {proc.returncode}: {err}")
                disk_rep = json.loads(env.report.read_text())
                self.assertIn(int(signal.SIGTERM), (disk_rep.get("cleanup") or {}).get("deferred_signals", []))
                # Server MUST be dead and zero leftovers remain.
                with self.assertRaises(ProcessLookupError):
                    os.kill(server_pid, 0)
                self.assertClean(env)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

    def test_report_publication_late_refusal_and_oserror_consistent_verdicts(self) -> None:
        """R2-10: late report symlink refusal and OSError during publication keep all verdict fields consistent."""
        import errno as _errno

        # Case 1: Late symlink swapped at --report-out during scenario execution (after validate_args)
        with fake_env() as env:
            victim = env.root / "victim.txt"
            victim.write_text("UNTOUCHED")

            def _swap_report_symlink(_ctx: Any) -> dict[str, Any]:
                # R4 P1-2: the provisional non-passing report is on disk before any scenario runs.
                self.assertEqual(json.loads(env.report.read_text())["outcome"], "IN_PROGRESS")
                env.report.unlink()
                env.report.symlink_to(victim)
                return {"passed": True}

            with mock.patch.dict(h.SCENARIO_FUNCS, {"watch": _swap_report_symlink}):
                code, rep = env.run(["--scenarios", "watch"])
            self.assertEqual(code, h.EXIT_REFUSED, diag(rep))
            self.assertFalse(rep["passed"])
            self.assertEqual(rep["outcome"], "REFUSED")
            self.assertEqual(rep["status"], "REFUSED")
            self.assertFalse(rep["counts_for_gate"])
            self.assertEqual(rep["gate_gaps"], ["refused"])
            ec = rep["exit_criteria"]
            self.assertEqual(ec["outcome"], "REFUSED")
            self.assertEqual(ec["status"], "REFUSED")
            self.assertFalse(ec["passed"])
            self.assertFalse(ec["counts_for_gate"])
            self.assertFalse(ec["no_acknowledged_write_lost"])
            self.assertEqual(victim.read_text(), "UNTOUCHED")
            self.assertClean(env)

        # Case 2: OSError during write_report is caught cleanly with consistent FAIL verdicts
        with fake_env() as env:
            def _pass_watch(_ctx: Any) -> dict[str, Any]:
                return {"passed": True}

            with mock.patch.dict(h.SCENARIO_FUNCS, {"watch": _pass_watch}), mock.patch.object(
                h, "write_report", side_effect=OSError(_errno.ENOSPC, "No space left on device")
            ):
                code, rep = env.run(["--scenarios", "watch"])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertFalse(rep["passed"])
            self.assertEqual(rep["outcome"], "FAIL")
            self.assertEqual(rep["status"], "FAIL")
            self.assertFalse(rep["counts_for_gate"])
            self.assertEqual(rep["error_detail"]["type"], "OSError")
            self.assertIn("report publication failed", rep["error"])
            ec = rep["exit_criteria"]
            self.assertEqual(ec["outcome"], "FAIL")
            self.assertEqual(ec["status"], "FAIL")
            self.assertFalse(ec["passed"])
            self.assertFalse(ec["counts_for_gate"])
            self.assertFalse(ec["no_acknowledged_write_lost"])
            self.assertClean(env)

    def test_r3_3_signal_during_report_publication_cancels_published_verdict(self) -> None:
        """R3 P1-3: SIGTERM delivered inside write_report flips the run to FAIL on disk and in the exit code."""
        import errno as _errno

        def _pass_watch(_ctx: Any) -> dict[str, Any]:
            return {"passed": True}

        prev_handler = signal.getsignal(signal.SIGTERM)
        for republish_fails in (False, True):
            real_write = h.write_report
            calls = [0]

            def _write_then_sigterm(path: pathlib.Path, report: dict[str, Any], **kw: Any) -> Any:
                if report.get("outcome") == "IN_PROGRESS":
                    return real_write(path, report, **kw)  # provisional report (R4 P1-2)
                calls[0] += 1
                if calls[0] == 1:
                    ident = real_write(path, report, **kw)
                    os.kill(os.getpid(), signal.SIGTERM)
                    return ident
                if republish_fails:
                    raise OSError(_errno.ENOSPC, "No space left on device")
                return real_write(path, report, **kw)

            with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"watch": _pass_watch}), mock.patch.object(
                h, "write_report", side_effect=_write_then_sigterm
            ):
                code, rep = env.run(["--scenarios", "watch"])
                self.assertEqual(code, h.EXIT_FAIL, (republish_fails, diag(rep)))
                self.assertGreaterEqual(calls[0], 2, "cancelled verdict must be re-published")
                self.assertFalse(rep["passed"])
                self.assertEqual((rep["outcome"], rep["exit_criteria"]["outcome"]), ("FAIL", "FAIL"))
                self.assertEqual(rep["interrupted"]["signal"], int(signal.SIGTERM))
                self.assertIn(int(signal.SIGTERM), rep["cleanup"]["deferred_signals"])
                if republish_fails:
                    self.assertFalse(env.report.exists(), "superseded prep-pass publication must be retracted")
                else:
                    disk = json.loads(env.report.read_text())
                    self.assertEqual((disk["outcome"], disk["passed"]), ("FAIL", False))
                    self.assertIn(int(signal.SIGTERM), disk["cleanup"]["deferred_signals"])
                self.assertClean(env)
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_handler, "SIGTERM handler must be restored")

    def test_r3_9_publication_eio_never_leaves_passing_report(self) -> None:
        """R3 P1-9 E2E: EIO on the directory fsync after os.replace exits 1 with no prep-pass report on disk."""
        import errno as _errno
        import stat as _stat

        def _pass_watch(_ctx: Any) -> dict[str, Any]:
            return {"passed": True}

        real_fsync = os.fsync

        def _dir_eio(fd: int) -> None:
            if _stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_errno.EIO, "Input/output error")
            real_fsync(fd)

        with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"watch": _pass_watch}):
            # Directory fsync fails for EVERY publication, including the provisional report.
            with mock.patch("os.fsync", side_effect=_dir_eio):
                code, rep = env.run(["--scenarios", "watch"])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertEqual(rep["outcome"], "FAIL")
            self.assertIn("report publication failed", rep["error"])
            if env.report.exists():
                self.assertNotIn(json.loads(env.report.read_text())["outcome"], ("prep-pass", "PASS"))
            self.assertClean(env)

        fsync_patch = mock.patch("os.fsync", side_effect=_dir_eio)

        def _pass_watch_then_dir_eio(_ctx: Any) -> dict[str, Any]:
            fsync_patch.start()  # only the FINAL (passing) publication hits EIO
            return {"passed": True}

        with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"watch": _pass_watch_then_dir_eio}):
            try:
                code, rep = env.run(["--scenarios", "watch"])
            finally:
                fsync_patch.stop()
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertEqual(rep["cleanup"]["publication_error"]["rollback"], h.ROLLBACK_UNLINKED)
            self.assertEqual(rep["outcome"], "FAIL")
            self.assertIn("report publication failed", rep["error"])
            self.assertTrue(rep["cleanup"]["report_publication_failed"])
            if env.report.exists():
                self.assertNotIn(json.loads(env.report.read_text())["outcome"], ("prep-pass", "PASS"))
            self.assertClean(env)

    def test_r4_1_signal_around_handler_restore_never_leaves_inconsistent_exit(self) -> None:
        """R4 P1-1: SIGINT + SIGTERM around handler restoration / after run() never yield -15 with prep-pass on disk."""
        driver = (
            "import importlib.util, os, pathlib, signal, sys, time\n"
            "spec = importlib.util.spec_from_file_location('h', sys.argv[1])\n"
            "h = importlib.util.module_from_spec(spec); sys.modules['h'] = h; spec.loader.exec_module(h)\n"
            "mode, marker = sys.argv[2], pathlib.Path(sys.argv[3])\n"
            "h.SCENARIO_FUNCS['watch'] = lambda ctx: {'passed': True}\n"
            "h.refuse_volatile = lambda path, fs: 'ext4'\n"
            "real_signal = signal.signal\n"
            "def hooked(sig, handler):\n"
            "    if sig == signal.SIGTERM and handler in (signal.SIG_DFL, signal.SIG_IGN) and not marker.exists():\n"
            "        marker.write_text('restore')\n"
            "        os.kill(os.getpid(), signal.SIGINT)\n"
            "        r = real_signal(sig, handler)\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "        time.sleep(0.2)\n"
            "        return r\n"
            "    return real_signal(sig, handler)\n"
            "signal.signal = hooked\n"
            "real_run = h.run\n"
            "def run_then_sigterm(*a, **kw):\n"
            "    r = real_run(*a, **kw)\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
            "    time.sleep(0.2)\n"
            "    return r\n"
            "argv = sys.argv[4:]\n"
            "if mode == 'main':\n"
            "    h.run = run_then_sigterm\n"
            "    sys.exit(h.main(argv))\n"
            "code, rep = h.run(argv, fs_type_of=lambda _p: 'ext4')\n"
            "sys.exit(code)\n"
        )
        for mode in ("run", "main"):
            with fake_env() as env:
                marker = env.root / f"{mode}-restore-hook.txt"
                proc = subprocess.run(
                    [
                        sys.executable, "-c", driver, str(HARNESS_PATH), mode, str(marker),
                        "--bin-dir", str(env.bin_dir), "--work-dir", str(env.work_dir),
                        "--report-out", str(env.report), "--scenarios", "watch",
                    ],
                    env={**os.environ, "CRASH_POWERLOSS_HARNESS": str(HARNESS_PATH)},
                    capture_output=True, text=True, timeout=120,
                )
                disk = json.loads(env.report.read_text())
                passing_on_disk = disk["outcome"] in ("PASS", "prep-pass")
                self.assertEqual(
                    proc.returncode == 0, passing_on_disk,
                    f"{mode}: exit {proc.returncode} vs on-disk outcome {disk['outcome']}: {proc.stderr[-1500:]}",
                )
                self.assertNotEqual(proc.returncode, -signal.SIGTERM, (mode, disk["outcome"]))
                if mode == "run":
                    self.assertTrue(marker.exists(), "the restore hook must have fired")
                self.assertClean(env)

    def test_r4_1_signal_before_replace_never_publishes_passing_report(self) -> None:
        """R4 P1-1: a SIGTERM arriving before os.replace means prep-pass is never published at all."""
        armed = [False]
        sent = [False]
        published: list[str] = []
        real_finalize, real_fchmod, real_replace = h._finalize_verdict, os.fchmod, os.replace

        def _finalize(report: dict[str, Any], code: int) -> int:
            out = real_finalize(report, code)
            if report.get("outcome") == "prep-pass":
                armed[0] = True
            return out

        def _fchmod(fd: int, mode: int) -> None:
            real_fchmod(fd, mode)
            if armed[0] and not sent[0]:
                sent[0] = True
                os.kill(os.getpid(), signal.SIGTERM)  # lands while the temp report is being written

        with fake_env() as env:
            def _replace(src: Any, dst: Any, *, src_dir_fd: int | None = None, dst_dir_fd: int | None = None) -> None:
                if str(dst) == env.report.name and src_dir_fd is not None:
                    fd = os.open(src, os.O_RDONLY, dir_fd=src_dir_fd)
                    with os.fdopen(fd, "rb") as fh:
                        published.append(json.loads(fh.read())["outcome"])
                real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

            prev = signal.getsignal(signal.SIGTERM)
            with mock.patch.dict(h.SCENARIO_FUNCS, {"watch": lambda _ctx: {"passed": True}}), \
                    mock.patch.object(h, "_finalize_verdict", side_effect=_finalize), \
                    mock.patch("os.fchmod", side_effect=_fchmod), mock.patch("os.replace", side_effect=_replace):
                code, rep = env.run(["--scenarios", "watch"])
            self.assertEqual(signal.getsignal(signal.SIGTERM), prev)
            self.assertTrue(sent[0], "SIGTERM must have been delivered during publication")
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertEqual(rep["interrupted"]["signal"], int(signal.SIGTERM))
            self.assertNotIn("prep-pass", published, f"a passing report was published: {published}")
            self.assertEqual(published[0], "IN_PROGRESS")
            self.assertEqual(json.loads(env.report.read_text())["outcome"], "FAIL")
            self.assertClean(env)

    def test_r4_2_publication_rollback_failure_is_loud_and_consistent(self) -> None:
        """R4 P1-2: provisional report first; EROFS rollback is overwritten in place, or reported loudly."""
        import errno as _errno
        import stat as _stat

        real_fsync, real_unlink, real_replace = os.fsync, os.unlink, os.replace

        def _dir_eio(fd: int) -> None:
            if _stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_errno.EIO, "Input/output error")
            real_fsync(fd)

        for overwrite_fails in (False, True):
            with fake_env() as env:
                env.report.write_text(json.dumps({"outcome": "PASS", "passed": True}))  # stale report from an older run
                replaces = [0]

                def _erofs_unlink(path: Any, *a: Any, **kw: Any) -> None:
                    if str(path) == env.report.name:
                        raise OSError(_errno.EROFS, "Read-only file system")
                    real_unlink(path, *a, **kw)

                def _erofs_after_first(src: Any, dst: Any, **kw: Any) -> None:
                    replaces[0] += 1
                    if replaces[0] > 1:
                        raise OSError(_errno.EROFS, "Read-only file system")
                    real_replace(src, dst, **kw)

                patches = [
                    mock.patch("os.fsync", side_effect=_dir_eio),
                    mock.patch("os.unlink", side_effect=_erofs_unlink),
                ]
                if overwrite_fails:
                    patches += [
                        mock.patch("os.ftruncate", side_effect=OSError(_errno.EROFS, "Read-only file system")),
                        mock.patch("os.replace", side_effect=_erofs_after_first),
                    ]
                started: list[Any] = []

                def _pass_watch_then_fs_fails(_ctx: Any) -> dict[str, Any]:
                    self.assertEqual(json.loads(env.report.read_text())["outcome"], "IN_PROGRESS")
                    for pt in patches:
                        started.append(pt)
                        pt.start()
                    return {"passed": True}

                try:
                    with mock.patch.dict(h.SCENARIO_FUNCS, {"watch": _pass_watch_then_fs_fails}):
                        code, rep = env.run(["--scenarios", "watch"])
                finally:
                    for pt in reversed(started):
                        pt.stop()
                self.assertEqual(code, h.EXIT_FAIL, diag(rep))
                self.assertEqual(rep["outcome"], "FAIL")
                cl = rep["cleanup"]
                self.assertTrue(cl["report_publication_failed"])
                disk = json.loads(env.report.read_text())
                if overwrite_fails:
                    self.assertEqual(cl["publication_error"]["rollback"], h.ROLLBACK_FAILED)
                    self.assertTrue(cl["publication_rollback_failed"])
                    self.assertTrue(cl["report_retraction_failed"])
                    self.assertTrue(cl["passing_report_may_remain"])
                    self.assertIn("PASSING REPORT NOT RETRACTED", rep["error"])
                    self.assertTrue(cl["publication_alerts"])
                else:
                    self.assertEqual(cl["publication_error"]["rollback"], h.ROLLBACK_OVERWRITTEN)
                    self.assertNotIn("passing_report_may_remain", cl)
                    self.assertNotIn(disk["outcome"], h.PASSING_OUTCOMES)
                self.assertClean(env)

    def test_r4_8_info_panic_and_wal_error_then_oom_are_not_wal_refusals(self) -> None:
        """R4 P1-8 E2E: INFO `panicked ... corrupt WAL` and WAL error + `out of memory` both fail midfile."""
        for mode in ("info_panicked_wal", "wal_error_then_oom"):
            with fake_env() as env:
                code, rep = env.run(["--scenarios", "midfile"], {"midfile": mode})
                self.assertEqual(code, h.EXIT_FAIL, (mode, diag(rep)))
                m = scen(rep, "midfile")
                self.assertEqual(m["refusal_reason"], "non-wal-refusal-exit-1", mode)
                self.assertEqual(m["verdict"], "not-ready-non-wal-refusal-exit-1", mode)
                self.assertClean(env)

    def test_r4_9_combined_kill_watch_requires_precrash_history(self) -> None:
        """R4 P1-9: combined kill,watch commits a post-cursor ConfigMap ack and fails when history_required == 0."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill,watch", "--kill-cycles", "1"], {"watch_resume_stream": True})
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            self.assertGreaterEqual(scen(rep, "kill")["cycles"][-1]["precrash_history_acks"], 1)
            self.assertGreaterEqual(scen(rep, "watch")["resume"]["history_required"], 1)
            self.assertClean(env)
        orig_watch = h.SCENARIO_FUNCS["watch"]

        def watch_without_history(ctx: Any) -> dict[str, Any]:
            with mock.patch.object(h.OracleLedger, "acks_after", return_value=[]):
                return orig_watch(ctx)

        for faults, outcome in (({}, "expired-410"), ({"watch_resume_stream": True}, "streamed-no-history-oracle")):
            with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"watch": watch_without_history}):
                code, rep = env.run(["--scenarios", "kill,watch", "--kill-cycles", "1"], faults)
                self.assertEqual(code, h.EXIT_FAIL, (faults, diag(rep)))
                w = scen(rep, "watch")
                self.assertEqual(w["resume"]["history_required"], 0)
                self.assertEqual(w["resume"]["outcome"], outcome)
                self.assertTrue(any("history_required=0" in f for f in w["failures"]), w["failures"])
                self.assertClean(env)

    def test_midfile_recovered_intact_checks_sigterm_exit(self) -> None:
        """P1-9: midfile recovered-intact branch MUST check SIGTERM exit code 0."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "recover_intact", "sigterm_exit_code": 7})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            m = scen(rep, "midfile")
            self.assertEqual(m["verdict"], "recovered-intact")
            self.assertEqual(m["sigterm_exit_status"], 7)
            self.assertTrue(any("SIGTERM exit status 7" in f for f in m["failures"]), m["failures"])
            self.assertClean(env)
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "recover_intact", "sigterm_exit_code": 0})
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            m = scen(rep, "midfile")
            self.assertEqual(m["verdict"], "recovered-intact")
            self.assertTrue(m["recovery_verified"])
            self.assertEqual(m["sigterm_exit_status"], 0)
            self.assertClean(env)

    def test_torn_tail_dropped_followup_writes_fail(self) -> None:
        """P1-10: second restart after torn-tail follow-up writes must catch lost follow-up batch."""
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "torn-tail"], {"drop_followup_writes": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            t = scen(rep, "torn-tail")
            self.assertEqual(t["followup_restart"], "ready")
            self.assertFalse(t["recovery_verified"])
            self.assertGreater(t["durability_violations"], 0)
            self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"])
            self.assertClean(env)

    def test_unrelated_observer_not_killed_and_surviving_owned_fails(self) -> None:
        """P1-13: never SIGKILL unrelated observers; fail teardown if owned child survives."""
        observer: subprocess.Popen[bytes] | None = None
        orig_watch = h.SCENARIO_FUNCS["watch"]

        def watch_with_observer(ctx: Any) -> dict[str, Any]:
            nonlocal observer
            obs_file = ctx.run_dir / "observer-target.log"
            obs_file.write_text("watching\n")
            observer = subprocess.Popen(
                [sys.executable, "-c", "import sys, time; fh=open(sys.argv[1]); time.sleep(60)", str(obs_file)],
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            time.sleep(0.15)
            return orig_watch(ctx)

        with fake_env() as env:
            try:
                with mock.patch.dict(h.SCENARIO_FUNCS, {"watch": watch_with_observer}):
                    code, rep = env.run(["--scenarios", "watch"])
                self.assertEqual(code, h.EXIT_PASS, diag(rep))
                self.assertIsNotNone(observer)
                if observer is None:
                    self.fail("observer process not started")
                self.assertIsNone(observer.poll(), "unrelated observer MUST NOT be SIGKILLed!")
                self.assertIn(observer.pid, (rep.get("cleanup") or {}).get("observer_pids", []))
                self.assertEqual(list(env.work_dir.iterdir()), [], "run dir still removed cleanly")
            finally:
                if observer is not None:
                    observer.kill()
                    observer.wait(timeout=5)

        # Surviving owned child must fail teardown
        with fake_env() as env, mock.patch.object(h.ServerProcess, "cleanup", return_value=[999999]):
            code, rep = env.run(["--scenarios", "watch"])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertFalse(rep["passed"])
            self.assertEqual(rep["cleanup"]["surviving_owned_pids"], [999999])
            self.assertClean(env)

    def test_teardown_failure_fails_run_and_signals_route_to_teardown(self) -> None:
        """P1-12 & P1-13: remove_pinned_tree errors fail teardown; SIGTERM/SIGINT route through teardown."""
        # Teardown error must fail run (never ignore_errors=True)
        with fake_env() as env, mock.patch.object(h, "remove_pinned_tree", side_effect=OSError("EBUSY")):
            code, rep = env.run(["--scenarios", "watch"])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertFalse(rep["passed"])
            self.assertIn("teardown failed", rep["cleanup"]["teardown_error"])
        # Real SIGTERM and SIGINT sent to current process must route cleanly through teardown
        for sig in (signal.SIGTERM, signal.SIGINT):
            def send_sig(ctx: Any, _sig: int = sig) -> dict[str, Any]:
                s = ctx.server("sig", ctx.run_dir / "sig-data")
                s.start()
                s.require_ready(60)
                os.kill(os.getpid(), _sig)
                raise AssertionError("signal handler should have interrupted")

            with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"kill": send_sig}):
                code, rep = env.run(["--scenarios", "kill"])
                self.assertEqual(code, h.EXIT_FAIL, (sig, diag(rep)))
                self.assertIn(f"signal {int(sig)}", rep["error"])
                self.assertClean(env)

    def test_report_redacts_sensitive_flags_logs_and_errors(self) -> None:
        """P1-14: sensitive flags, echoed bearer tokens, and raw tracebacks never appear in report."""
        boot_tok = "super-secret-bootstrap-token-4242"
        api_tok = "ultra-secret-api-token-8484"
        with fake_env() as env:
            code, rep = env.run(
                [
                    "--scenarios", "midfile",
                    f"--server-arg=--bootstrap-token={boot_tok}",
                    "--server-arg=--token",
                    f"--server-arg={api_tok}",
                ],
                {"log_secret_echo": True},
            )
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            blob = json.dumps(rep)
            for secret in (boot_tok, api_tok, "top-secret-bearer-token-9876"):
                self.assertNotIn(secret, blob)
            self.assertNotIn("traceback", rep)
            self.assertIn("--bootstrap-token=<REDACTED>", rep["config"]["server_arg"])
            self.assertIn("--bootstrap-token=<REDACTED>", rep["server_argv_template"])
            self.assertClean(env)
        # Exception path emits structured error_detail (redacted) instead of raw traceback
        def boom_secret(_ctx: Any) -> dict[str, Any]:
            raise RuntimeError(f"boom with --bootstrap-token={boot_tok} Bearer bearer-secret-7777")

        with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"kill": boom_secret}):
            code, rep = env.run(["--scenarios", "kill", f"--server-arg=--bootstrap-token={boot_tok}"])
            self.assertEqual(code, h.EXIT_FAIL)
            self.assertNotIn("traceback", rep)
            self.assertIn("error_detail", rep)
            self.assertEqual(rep["error_detail"]["type"], "RuntimeError")
            self.assertTrue(rep["error_detail"]["frames"])
            blob = json.dumps(rep)
            self.assertNotIn(boot_tok, blob)
            self.assertNotIn("bearer-secret-7777", blob)
            self.assertClean(env)

    def test_non_rustkube_server_refused(self) -> None:
        with fake_env() as env:
            code, rep = env.run([], {"identity": {"gitCommit": "v1.31.0+k3s1"}})
            self.assertEqual(code, h.EXIT_REFUSED, diag(rep))
            self.assertIn("non-RustKube", rep["error"])
            self.assertEqual(rep["scenarios"], {})
            self.assertClean(env)

    def test_midfile_silent_truncation_fails(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "midfile"], {"midfile": "truncate"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            m = scen(rep, "midfile")
            self.assertEqual(m["verdict"], "silent-loss")
            self.assertGreater(m["lost_acknowledged_writes"], 0)
            self.assertClean(env)

    def test_torn_tail_intolerance_fails(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "torn-tail"], {"torn_tail": "refuse"})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            t = scen(rep, "torn-tail")
            self.assertEqual(t["restart"], "refused")
            self.assertFalse(t["recovery_verified"])
            self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"])
            self.assertClean(env)

    def test_nonzero_sigterm_exit_fails(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "watch"], {"sigterm_exit_code": 3})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertEqual(scen(rep, "watch")["sigterm_exit_status"], 3)
            self.assertClean(env)

    def test_orphaned_wal_lock_detected_and_cleaned(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill"], {"spawn_orphan": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            f = scen(rep, "kill")["failures"]
            self.assertTrue(any("orphaned lock" in x for x in f), f)
            self.assertTrue(any("orphan processes" in x for x in f), f)
            self.assertFalse(scen(rep, "kill")["cycles"][0]["wal_lock_free"])
            self.assertClean(env)

    def test_process_cleanup_on_exception(self) -> None:
        started: list[Any] = []

        def boom(ctx: Any) -> dict[str, Any]:
            s = ctx.server("boom", ctx.run_dir / "boom-data")
            s.start()
            s.require_ready(60)
            started.append(s.proc.pid)
            raise RuntimeError("injected harness failure")

        with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"kill": boom}):
            code, rep = env.run(["--scenarios", "kill"])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertIn("RuntimeError: injected harness failure", rep["error"])
            self.assertEqual(len(started), 1)
            with self.assertRaises(ProcessLookupError):
                os.kill(started[0], 0)
            self.assertClean(env)

    def test_keyboard_interrupt_cleans_up(self) -> None:
        def interrupted(ctx: Any) -> dict[str, Any]:
            s = ctx.server("intr", ctx.run_dir / "intr-data")
            s.start()
            s.require_ready(60)
            raise KeyboardInterrupt("signal 15")

        with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"kill": interrupted}):
            code, rep = env.run(["--scenarios", "kill"])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertIn("KeyboardInterrupt", rep["error"])
            self.assertClean(env)


    def test_r5_12_sigint_during_cursor_collection_joins_every_writer(self) -> None:
        """R5 P1-12: an interrupt while collecting the pre-crash cursor leaves ZERO writer threads alive after run()."""
        real_list_rv = h.list_rv
        fired: list[int] = []

        def _interrupting_list_rv(kube: Any, ns: str) -> int:
            if not fired:
                fired.append(1)
                live = [t for t in threading.enumerate() if t.name.startswith(h.WRITER_THREAD_PREFIX) and t.is_alive()]
                self.assertTrue(live, "writers must be running while the cursor is collected")
                signal.pthread_kill(threading.main_thread().ident or 0, signal.SIGINT)
                time.sleep(0.5)  # the SignalInterrupt is raised here, mid cursor collection
            return real_list_rv(kube, ns)

        with fake_env() as env, mock.patch.object(h, "list_rv", side_effect=_interrupting_list_rv):
            code, rep = env.run(["--scenarios", "kill"])
            leaked = [t.name for t in threading.enumerate() if t.name.startswith(h.WRITER_THREAD_PREFIX) and t.is_alive()]
            self.assertEqual(leaked, [], "no writer thread may outlive run()")
            self.assertEqual(fired, [1])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertIn("SignalInterrupt", rep["error"])
            self.assertClean(env)

    def test_r6_12_sigint_between_writer_thread_starts_joins_every_writer(self) -> None:
        """R6 P1-12: one SIGINT between the first and second writer thread start leaves ZERO writers alive after run()."""
        real_start = threading.Thread.start
        writers: list[threading.Thread] = []
        first_alive: list[bool] = []
        not_interrupted: list[int] = []
        loads: list[Any] = []

        class _CapturingLoad(h.WriteLoad):
            def __init__(self, *a: Any, **kw: Any) -> None:
                super().__init__(*a, **kw)
                loads.append(self)

        def _start(t: threading.Thread) -> None:
            if t.name.startswith(h.WRITER_THREAD_PREFIX):
                writers.append(t)
                if len(writers) == 2:
                    first_alive.append(writers[0].is_alive())
                    signal.pthread_kill(threading.main_thread().ident or 0, signal.SIGINT)
                    time.sleep(0.5)  # the SignalInterrupt is raised here, before the 2nd writer starts
                    not_interrupted.append(1)
            real_start(t)

        with fake_env() as env, mock.patch.object(threading.Thread, "start", _start), \
                mock.patch.object(h, "WriteLoad", _CapturingLoad):
            code, rep = env.run(["--scenarios", "kill"])
            leaked = [t.name for t in threading.enumerate() if t.name.startswith(h.WRITER_THREAD_PREFIX) and t.is_alive()]
            self.assertEqual(leaked, [], "no writer thread may outlive run()")
            self.assertEqual((len(writers), first_alive, not_interrupted), (2, [True], []))
            self.assertIsNone(writers[1].ident, "the interrupt landed before the 2nd writer started")
            self.assertEqual(len(loads), 1)
            self.assertTrue(loads[0]._stop.is_set(), "the partially started load was stopped")
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            self.assertIn("SignalInterrupt", rep["error"])
            self.assertClean(env)

# ---------------------------------------------------------------------------
# Harness defect regressions (fail fast, preserved post-mortem, real gate mode)
# ---------------------------------------------------------------------------


def _ack_ledger(n: int, path: pathlib.Path | None = None) -> tuple[Any, dict[str, dict[str, Any]]]:
    led = h.OracleLedger(path)
    server: dict[str, dict[str, Any]] = {}
    for i in range(n):
        kind = list(h.KINDS)[i % 4]
        o = obj_for(kind, f"k{i:02d}", 1, f"uid{i}", 100 + i, seed=i)
        key = h.object_key(kind, "ns", f"k{i:02d}")
        server[key] = o
        m = o["metadata"]
        led.record_ack(key, h.Ack(kind, "ns", m["name"], m["uid"], int(m["resourceVersion"]), h.content_digest(kind, o), 1, 3))
    return led, server


class TestFailFastVerifyRestart(unittest.TestCase):
    """Defect 1: `_verify_restart` fails on the FIRST lost/divergent acked write, with exact diagnostics."""

    def _run_verify(self, led: Any, server: dict[str, dict[str, Any]], cycle: int = 7) -> tuple[list[str], Any, str]:
        reads: list[str] = []

        def fetch(kind: str, ns: str, name: str) -> tuple[int, Any]:
            key = h.object_key(kind, ns, name)
            reads.append(key)
            o = server.get(key)
            return (200, o) if o else (404, None)

        buf = io.StringIO()
        failures: list[str] = ["earlier: exit status"]
        with mock.patch.object(h, "make_fetch", return_value=fetch), mock.patch.object(h, "list_rv", return_value=10**6), \
                contextlib.redirect_stderr(buf), self.assertRaises(h.DurabilityViolation) as cm:
            h._verify_restart("kill", object(), led, "ns", cycle, 0, failures)
        return reads, cm.exception, buf.getvalue()

    def test_first_lost_write_aborts_with_key_cycle_expected_observed(self) -> None:
        led, server = _ack_ledger(32)
        keys = sorted(server)
        first, second = keys[5], keys[20]
        exp = led.acked[first]
        del server[first], server[second]
        reads, e, err = self._run_verify(led, server)
        # Fail fast: nothing after the first violating key is read.
        self.assertEqual(reads, keys[:6])
        v = e.violation
        self.assertEqual((v["key"], v["verdict"], v["cycle"]), (first, h.VERDICT_LOST, 7))
        self.assertEqual(v["expected"]["uid"], exp.uid)
        self.assertEqual(v["expected"]["rv_min"], exp.rv)
        self.assertEqual(v["expected"]["value_sha256"], exp.digest)
        self.assertEqual(v["observed"], {"status": 404})
        for needle in (first, "cycle 7", h.VERDICT_LOST, exp.digest, f"rv_min={exp.rv}", "status=404"):
            self.assertIn(needle, str(e))
            self.assertIn(needle, err, "violation must be logged, not swallowed")
        res = e.partial_result()
        self.assertEqual((res["passed"], res["lost_acknowledged_writes"], res["durability_violations"]), (False, 1, 1))
        self.assertEqual(res["failures"][0], "earlier: exit status")
        self.assertIn(first, res["failures"][-1])

    def test_first_divergent_write_reports_expected_vs_observed_value_and_rv(self) -> None:
        led, server = _ack_ledger(12)
        keys = sorted(server)
        victim = keys[3]
        kind, _, _ = h.split_key(victim)
        server[victim]["metadata"]["annotations"][h.PAYLOAD_ANNOTATION] = "tampered"
        server[victim]["metadata"]["resourceVersion"] = str(led.acked[victim].rv + 5)
        server[keys[8]]["metadata"]["uid"] = "other"
        reads, e, err = self._run_verify(led, server, cycle=42)
        self.assertEqual(reads, keys[:4])
        v = e.violation
        self.assertEqual((v["key"], v["verdict"], v["cycle"]), (victim, h.VERDICT_CONTENT, 42))
        observed_digest = h.content_digest(kind, server[victim])
        self.assertEqual(v["observed"]["value_sha256"], observed_digest)
        self.assertEqual(v["observed"]["rv"], led.acked[victim].rv + 5)
        self.assertNotEqual(v["expected"]["value_sha256"], observed_digest)
        for needle in (victim, "cycle 42", v["expected"]["value_sha256"], observed_digest):
            self.assertIn(needle, err)

    def test_list_rv_regression_aborts(self) -> None:
        led, server = _ack_ledger(4)
        fetch = lambda k, ns, n: (200, server[h.object_key(k, ns, n)])  # noqa: E731
        failures: list[str] = []
        with mock.patch.object(h, "make_fetch", return_value=fetch), mock.patch.object(h, "list_rv", return_value=5), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(h.DurabilityViolation) as cm:
            h._verify_restart("kill", object(), led, "ns", 3, 99, failures)
        self.assertEqual(cm.exception.violation["verdict"], "list-rv-regression")
        self.assertEqual((cm.exception.violation["expected"]["rv_min"], cm.exception.violation["observed"]["rv"]), (99, 5))

    def test_e2e_dropped_write_stops_kill_cycles_immediately(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "kill", "--kill-cycles", "3"], {"drop_key_on_restart": True})
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            fv = rep["first_violation"]
            self.assertEqual((fv["verdict"], fv["cycle"]), (h.VERDICT_LOST, 1))
            self.assertEqual(fv["observed"], {"status": 404})
            self.assertTrue(fv["expected"]["value_sha256"])
            k = scen(rep, "kill")
            self.assertEqual(k["aborted"], "fail-fast-durability-violation")
            # Start 1 + the first restart only: no further cycle ran past the violation.
            self.assertEqual(len(env.argvs()), 2)
            self.assertFalse(rep["exit_criteria"]["no_acknowledged_write_lost"])
            self.assertGreaterEqual(rep["exit_criteria"]["lost_acknowledged_writes"], 1)
            self.assertEqual(env.leftovers(), [])


class TestFailedRunPreservesLedger(unittest.TestCase):
    """Defect 2: a failed/interrupted run NEVER deletes the acked-write ledger or the run dir."""

    def test_durability_failure_keeps_run_dir_and_ledger_and_prints_paths(self) -> None:
        with fake_env() as env:
            buf = io.StringIO()
            code, rep = env.run(["--scenarios", "kill"], {"drop_key_on_restart": True}, stderr=buf)
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            run_dir = pathlib.Path(rep["run_dir"])
            self.assertTrue(run_dir.is_dir(), "failed run dir must be preserved")
            self.assertEqual(rep["run_dir_preserved"], "failure")
            ledger = run_dir / "kill-ledger.jsonl"
            self.assertEqual(rep["ledgers"], [str(ledger)])
            # Post-mortem can re-verify every acked write, including the lost one.
            persisted = h.OracleLedger.load(ledger)
            self.assertIn(rep["first_violation"]["key"], persisted.acked)
            self.assertGreater(persisted.total_acks, 0)
            self.assertIn(f"preserved run dir {run_dir}", buf.getvalue())
            self.assertIn(f"preserved acked-write ledger {ledger}", buf.getvalue())
            disk = json.loads(env.report.read_text())
            self.assertEqual((disk["run_dir"], disk["outcome"]), (str(run_dir), "FAIL"))
            self.assertEqual(list(env.work_dir.iterdir()), [run_dir])
            self.assertEqual(env.leftovers(), [])

    def test_mid_run_error_keeps_ledger(self) -> None:
        """The 2026-12-06 1000-cycle run died with `only 18 acks before timeout` and lost its ledger."""
        def dies_mid_run(ctx: Any) -> dict[str, Any]:
            led = ctx.ledger("kill")
            o = obj_for("ConfigMap", "a", 1, "u1", 10)
            led.record_ack("ConfigMap/ns/a", h.Ack("ConfigMap", "ns", "a", "u1", 10, h.content_digest("ConfigMap", o), 1, 297))
            raise h.VerificationError("kill cycle 298: only 18 acks before timeout")

        with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"kill": dies_mid_run}):
            code, rep = env.run(["--scenarios", "kill"])
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            ledger = pathlib.Path(rep["ledgers"][0])
            self.assertTrue(ledger.is_file())
            self.assertEqual(h.OracleLedger.load(ledger).acked["ConfigMap/ns/a"].cycle, 297)

    def test_interrupt_keeps_ledger_and_main_prints_paths(self) -> None:
        def interrupted(ctx: Any) -> dict[str, Any]:
            ctx.ledger("kill").record_event("probe")
            raise h.SignalInterrupt("signal 15")

        with fake_env() as env, mock.patch.dict(h.SCENARIO_FUNCS, {"kill": interrupted}):
            out = io.StringIO()
            argv = ["--bin-dir", str(env.bin_dir), "--work-dir", str(env.work_dir), *FAST, "--scenarios", "kill"]
            with mock.patch.object(h, "filesystem_type", return_value="ext4"), \
                    mock.patch.object(h, "run", lambda a, restore_signal_handlers=True: h_run(a, fs_type_of=lambda _p: "ext4", restore_signal_handlers=True)), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = h.main(argv)
            self.assertEqual(code, h.EXIT_FAIL)
            summary = json.loads(out.getvalue().strip().splitlines()[-1])
            self.assertTrue(pathlib.Path(summary["run_dir"]).is_dir())
            self.assertTrue(all(pathlib.Path(x).is_file() for x in summary["ledgers"]))
            self.assertEqual(len(summary["ledgers"]), 1)

    def test_passing_run_still_removes_run_dir(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--scenarios", "torn-tail"])
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            self.assertNotIn("run_dir", rep)
            self.assertEqual(list(env.work_dir.iterdir()), [])


h_run = h.run


def real_runtime_checks(n: int, **over: Any) -> dict[str, Any]:
    rc = {
        "runtime": "real", "readoption_checks": n, "readoption_verified": True,
        "leak_checks": n, "leaks": [], "leak_checks_verified": True, "teardown_leak_free": True,
    }
    rc.update(over)
    return rc


def gate_report(argv_tpl: list[str], runtime_checks: dict[str, Any] | None, n: int = 1000) -> dict[str, Any]:
    ok = {"passed": True, "lost_acknowledged_writes": 0, "durability_violations": 0, "recovery_verified": True, "readback_status": "verified"}
    kill = {**ok, "kill_cycles": n, "kills_under_write_load": n, "idle_kills": 0}
    if runtime_checks is not None:
        kill["runtime_checks"] = runtime_checks
    sc = {"kill": kill, "watch": {"passed": True}, "torn-tail": dict(ok), "midfile": dict(ok)}
    rep: dict[str, Any] = {"passed": True, "scenarios": sc, "server_argv_template": argv_tpl}
    rep["exit_criteria"] = h.exit_criteria(rep)
    return rep


class TestRealRuntimeGateMode(unittest.TestCase):
    """Defect 3: `--runtime real` can earn counts_for_gate=True, but ONLY on verified runtime evidence."""

    REAL_ARGV = ["server", "--single-node", "--wal-fdatasync", "--no-proxy"]

    def test_server_argv_runtime_modes(self) -> None:
        b, d = pathlib.Path("/b/rustkube-server-single"), pathlib.Path("/d")
        self.assertIn("--fake-runtime", h.build_server_argv(b, d, 1, []))
        real = h.build_server_argv(b, d, 1, ["--runtime-socket=/run/rustkube/rt.sock"], "real")
        # The built-in CoreDNS add-on is off in both modes: its pod is not part of the sentinel steady state.
        self.assertIn("--no-coredns", real)
        self.assertIn("--no-coredns", h.build_server_argv(b, d, 1, []))
        self.assertNotIn("--fake-runtime", real)
        self.assertIn("--wal-fdatasync", real)
        for bad in ("--spawn-runtime", "--fake-runtime"):
            with self.assertRaises(h.SafetyError):
                h.build_server_argv(b, d, 1, [bad], "real")
        with self.assertRaises(h.SafetyError):
            h.build_server_argv(b, d, 1, ["--fake-runtime"], "fake")
        with self.assertRaises(h.SafetyError):
            h.build_server_argv(b, d, 1, [], "bogus")
        a = h.build_parser().parse_args(["--bin-dir", "/b", "--work-dir", "/w", "--runtime", "real"])
        self.assertEqual(a.runtime, "real")
        self.assertEqual(h.build_parser().parse_args(["--bin-dir", "/b", "--work-dir", "/w"]).runtime, "fake")

    def test_counts_for_gate_only_with_complete_real_runtime_evidence(self) -> None:
        full = gate_report(self.REAL_ARGV, real_runtime_checks(1000))
        self.assertEqual(full["exit_criteria"]["not_covered_here"], [])
        self.assertTrue(full["exit_criteria"]["containers_readopted"])
        self.assertTrue(full["exit_criteria"]["no_leaked_netns_ip_mount"])
        self.assertEqual(h.compute_run_outcome(full, h.EXIT_PASS), ("PASS", True, []))
        # Dropping --fake-runtime alone (no sentinel evidence) is NOT a gate pass.
        bare = gate_report(self.REAL_ARGV, None)
        self.assertEqual(h.compute_run_outcome(bare, h.EXIT_PASS)[:2], ("prep-pass", False))
        self.assertEqual(sorted(bare["exit_criteria"]["not_covered_here"]), sorted(h.RUNTIME_CRITERIA))
        # Evidence recorded by a fake-runtime kill scenario never counts, whatever its counters say.
        fake_ev = gate_report(self.REAL_ARGV, real_runtime_checks(1000, runtime="fake"))
        self.assertEqual(fake_ev["exit_criteria"]["runtime"], "fake")
        self.assertIn("fake-runtime-uncovered-criteria", h.compute_run_outcome(fake_ev, h.EXIT_PASS)[2])
        # Forged "real" evidence on a --fake-runtime argv never counts.
        forged = gate_report(self.REAL_ARGV + ["--fake-runtime"], real_runtime_checks(1000))
        self.assertIn("fake-runtime-uncovered-criteria", h.compute_run_outcome(forged, h.EXIT_PASS)[2])
        partial = {
            "readoption_checks": (real_runtime_checks(1000, readoption_checks=999), h.CRITERION_READOPTED),
            "readoption_verified": (real_runtime_checks(1000, readoption_verified=False), h.CRITERION_READOPTED),
            "leak_checks": (real_runtime_checks(1000, leak_checks=10), h.CRITERION_NO_LEAKS),
            "leaks": (real_runtime_checks(1000, leaks=["entry:/run/netns/x"]), h.CRITERION_NO_LEAKS),
            "teardown": (real_runtime_checks(1000, teardown_leak_free=False), h.CRITERION_NO_LEAKS),
            "leak_verified": (real_runtime_checks(1000, leak_checks_verified=False), h.CRITERION_NO_LEAKS),
        }
        for name, (rc, crit) in partial.items():
            rep = gate_report(self.REAL_ARGV, rc)
            out, gate, gaps = h.compute_run_outcome(rep, h.EXIT_PASS)
            self.assertEqual((out, gate), ("prep-pass", False), name)
            self.assertIn("runtime-criteria-unverified", gaps, name)
            self.assertEqual(rep["exit_criteria"]["not_covered_here"], [crit], name)

    def test_sentinel_identity_and_readoption_mismatch(self) -> None:
        pod = {
            "metadata": {"uid": "u"},
            "status": {
                "phase": "Running", "podIP": "10.1.0.5", "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [{"name": "s", "containerID": "rk://a", "restartCount": 0, "ready": True,
                                       "state": {"running": {"startedAt": "t0"}}}],
            },
        }
        ident, why = h.sentinel_identity(pod)
        self.assertEqual(why, "")
        self.assertIsNone(h.readoption_mismatch(ident, pod))
        for path, val in ((("containerID",), "rk://b"), (("restartCount",), 1), (("state", "running", "startedAt"), "t1")):
            p2 = json.loads(json.dumps(pod))
            tgt = p2["status"]["containerStatuses"][0]
            for k in path[:-1]:
                tgt = tgt[k]
            tgt[path[-1]] = val
            self.assertIsNotNone(h.readoption_mismatch(ident, p2), path)
        p3 = json.loads(json.dumps(pod))
        p3["status"]["podIP"] = "10.1.0.6"
        self.assertIn("podIP", h.readoption_mismatch(ident, p3) or "")
        self.assertIsNotNone(h.readoption_mismatch(ident, None))
        p4 = json.loads(json.dumps(pod))
        p4["status"]["conditions"][0]["status"] = "False"
        self.assertIsNone(h.sentinel_identity(p4)[0])

    READY_POD = {
        "metadata": {"uid": "u"},
        "status": {
            "phase": "Running", "podIP": "10.1.0.5", "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"name": "s", "containerID": "rk://a", "restartCount": 0, "ready": True,
                                   "state": {"running": {"startedAt": "t0"}}}],
        },
    }

    def _sa_kube(self, sa_replies: list[Any]) -> Any:
        """Fake client: ServiceAccount/default GETs pop `sa_replies` (a status or an
        exception; the last one repeats); pod create/GET always succeed. `calls` keeps order."""
        pod = self.READY_POD

        class _SaKube:
            calls: list[tuple[str, str]] = []

            def get(self, path: str, timeout: float = 15.0) -> tuple[int, Any]:
                self.calls.append(("GET", path))
                if path.endswith("/serviceaccounts/default"):
                    r = sa_replies.pop(0) if len(sa_replies) > 1 else sa_replies[0]
                    if isinstance(r, BaseException):
                        raise r
                    return r, {"kind": "Status", "code": r}
                return 200, pod

            def request(self, method: str, path: str, body: Any = None, **_kw: Any) -> tuple[int, Any]:
                self.calls.append((method, path))
                return 201, pod

        return _SaKube()

    def _checker(self, timeout: float) -> Any:
        return h.RuntimeChecker("cpl", "img", [], [], timeout, 0.0, snapshot=lambda: {"entries": [], "mounts": []})

    def test_sentinel_waits_for_default_service_account(self) -> None:
        kube = self._sa_kube([404, ConnectionResetError("reset"), 404, 503, 200])
        rc = self._checker(15.0)
        rc.setup(kube)
        sa = "/api/v1/namespaces/cpl/serviceaccounts/default"
        post = ("POST", "/api/v1/namespaces/cpl/pods")
        self.assertEqual(kube.calls.count(post), 1)
        first_post = kube.calls.index(post)
        sa_gets = [i for i, c in enumerate(kube.calls) if c == ("GET", sa)]
        self.assertEqual(len(sa_gets), 5, kube.calls)
        self.assertLess(max(sa_gets), first_post, "sentinel pod created before ServiceAccount/default existed")
        self.assertIsNotNone(rc.identity)

    def test_sentinel_default_service_account_timeout_and_hard_error(self) -> None:
        kube = self._sa_kube([404])
        rc = self._checker(0.6)
        t0 = time.monotonic()
        with self.assertRaisesRegex(h.VerificationError, "ServiceAccount/default never appeared.*HTTP 404"):
            rc.setup(kube)
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertGreater(len(kube.calls), 1)
        self.assertNotIn("POST", [m for m, _ in kube.calls])
        # A non-transient status (auth broken) fails at once, still without a pod create.
        kube = self._sa_kube([403])
        with self.assertRaisesRegex(h.VerificationError, "ServiceAccount/default lookup failed"):
            self._checker(15.0).setup(kube)
        self.assertEqual([m for m, _ in kube.calls], ["GET"])

    def test_resource_snapshot_and_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            (root / "netns").mkdir()
            (root / "ipam" / "net1").mkdir(parents=True)
            mi = f"10 1 0:10 / / rw - ext4 /dev/root rw\n11 10 0:4 / {root}/netns/ns-a rw - nsfs nsfs rw\n".encode()
            base = h.snapshot_runtime_resources([root / "netns", root / "ipam"], mountinfo=mi)
            self.assertIn(f"nsfs:{root}/netns/ns-a", base["mounts"])
            (root / "netns" / "ns-b").write_text("")
            (root / "ipam" / "net1" / "10.1.0.9").write_text("")
            mi2 = mi + f"12 10 0:4 / {root}/netns/ns-b rw - nsfs nsfs rw\n".encode()
            cur = h.snapshot_runtime_resources([root / "netns", root / "ipam"], mountinfo=mi2)
            leaks = h.resource_leaks(base, cur)
            self.assertIn(f"entry:{os.path.realpath(root)}/netns/ns-b", leaks)
            self.assertIn(f"entry:{os.path.realpath(root)}/ipam/net1/10.1.0.9", leaks)
            self.assertIn(f"mount:nsfs:{root}/netns/ns-b", leaks)
            self.assertEqual(h.resource_leaks(cur, base), [])

    def test_cni_host_local_bookkeeping_ignored_but_lease_trips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            cni_nets = root / "cni" / "networks"
            netns = root / "netns"
            cni_nets.mkdir(parents=True)
            netns.mkdir()
            mi = b"10 1 0:10 / / rw - ext4 /dev/root rw\n"
            base = h.snapshot_runtime_resources([cni_nets, netns], mountinfo=mi)

            # Host-local creates <net>/{lock,last_reserved_ip.0} on first pod and keeps them after IP release.
            net_dir = cni_nets / "rk-cpl"
            net_dir.mkdir()
            (net_dir / "lock").write_text("")
            (net_dir / "last_reserved_ip.0").write_text("10.244.0.2")
            cur_clean = h.snapshot_runtime_resources([cni_nets, netns], mountinfo=mi)
            self.assertEqual(h.resource_leaks(base, cur_clean), [])

            # Negative (Policy 21): a planted per-IP lease file MUST still trip the leak check.
            lease = net_dir / "10.244.0.2"
            lease.write_text("sandbox-id\neth0\n")
            cur_leaked = h.snapshot_runtime_resources([cni_nets, netns], mountinfo=mi)
            leaks = h.resource_leaks(base, cur_leaked)
            self.assertIn(f"entry:{os.path.realpath(lease)}", leaks)
            lease.unlink()

            # Negative: unexpected filenames in cni/networks or `lock` outside cni/networks MUST still trip.
            bogus = net_dir / "last_reserved_ip.bak"
            bogus.write_text("")
            other_lock = netns / "lock"
            other_lock.write_text("")
            cur_bogus = h.snapshot_runtime_resources([cni_nets, netns], mountinfo=mi)
            leaks_bogus = h.resource_leaks(base, cur_bogus)
            self.assertIn(f"entry:{os.path.realpath(bogus)}", leaks_bogus)
            self.assertIn(f"entry:{os.path.realpath(other_lock)}", leaks_bogus)

    def _real_run(self, env: FakeEnv, faults: dict[str, Any] | None = None, scenarios: str | None = None) -> tuple[int, dict[str, Any], pathlib.Path]:
        rt = env.root / "hostrt"
        (rt / "ipam").mkdir(parents=True, exist_ok=True)  # the IPAM network dir predates the sentinel
        extra = ["--runtime", "real", "--leak-path", str(rt), "--sentinel-settle", "0.1", "--sentinel-final-settle", "0.2",
                 "--sentinel-ready-timeout", "15"]
        if scenarios:
            extra += ["--scenarios", scenarios]
        code, rep = env.run(extra, faults, runtime_dir=rt)
        return code, rep, rt

    def test_e2e_real_runtime_counts_for_gate(self) -> None:
        with fake_env() as env, mock.patch.object(h, "TARGET_INJECTED_CRASHES", 1):
            # Fresh apiserver: ServiceAccount/default is 404 (and pod create 403) at first.
            code, rep, rt = self._real_run(env, {"sa_missing_gets": 3})
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            self.assertEqual((rep["outcome"], rep["counts_for_gate"], rep["gate_gaps"]), ("PASS", True, []), diag(rep))
            rc = scen(rep, "kill")["runtime_checks"]
            n = scen(rep, "kill")["kill_cycles"]
            self.assertEqual((rc["runtime"], rc["readoption_checks"], rc["leak_checks"]), ("real", n, n))
            self.assertTrue(rc["readoption_verified"] and rc["leak_checks_verified"] and rc["teardown_leak_free"])
            self.assertEqual(rep["exit_criteria"]["not_covered_here"], [])
            self.assertTrue(env.argvs())
            self.assertTrue(all("--fake-runtime" not in a for a in env.argvs()))
            self.assertEqual(sorted(x.name for x in rt.iterdir()), ["ipam"])  # sentinel netns + IP released
            self.assertEqual(list((rt / "ipam").iterdir()), [])
            disk = json.loads(env.report.read_text())
            self.assertEqual((disk["outcome"], disk["counts_for_gate"]), ("PASS", True))
            self.assertClean(env)
        # The same run on the fake runtime never counts for the gate.
        with fake_env() as env, mock.patch.object(h, "TARGET_INJECTED_CRASHES", 1):
            code, rep = env.run([])
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            self.assertEqual((rep["outcome"], rep["counts_for_gate"]), ("prep-pass", False))
            self.assertIn("fake-runtime-uncovered-criteria", rep["gate_gaps"])

    def assertClean(self, env: FakeEnv) -> None:
        TestEndToEndFake.assertClean(self, env)  # type: ignore[arg-type]

    def test_e2e_container_restarted_instead_of_readopted_fails_fast(self) -> None:
        with fake_env() as env:
            code, rep, _ = self._real_run(env, {"readopt_restart": True}, "kill")
            self.assertEqual(code, h.EXIT_FAIL, diag(rep))
            fv = rep["first_violation"]
            self.assertEqual((fv["verdict"], fv["cycle"]), ("container-not-readopted", 1))
            self.assertIn("containerID", fv["observed"])
            self.assertFalse(rep["counts_for_gate"])
            self.assertFalse(rep["exit_criteria"]["containers_readopted"])
            self.assertEqual(len(env.argvs()), 2)
            self.assertTrue(pathlib.Path(rep["run_dir"]).is_dir())
            self.assertClean(env)

    def test_e2e_leaked_netns_fails_fast(self) -> None:
        for fault, cycle_of in (("leak_netns_on_restart", lambda n: 1), ("teardown_leak", lambda n: n)):
            with fake_env() as env:
                code, rep, rt = self._real_run(env, {fault: True}, "kill")
                self.assertEqual(code, h.EXIT_FAIL, (fault, diag(rep)))
                fv = rep["first_violation"]
                self.assertEqual(fv["verdict"], "leaked-resource", fault)
                self.assertEqual(fv["cycle"], cycle_of(2), fault)
                self.assertTrue(any(str(os.path.realpath(rt)) in x for x in fv["observed"]), (fault, fv))
                self.assertFalse(rep["exit_criteria"]["no_leaked_netns_ip_mount"], fault)
                self.assertFalse(rep["counts_for_gate"], fault)
                self.assertClean(env)


class TestRunSh(unittest.TestCase):
    def test_syntax(self) -> None:
        self.assertEqual(subprocess.run(["bash", "-n", str(RUN_SH)]).returncode, 0)

    def test_refusals_via_wrapper(self) -> None:
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-cpl-sh-"))
        try:
            p = subprocess.run(["bash", str(RUN_SH), "--bin-dir", str(tmp), "--work-dir", str(tmp), "--allow-volatile-wal"],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, h.EXIT_REFUSED, p.stderr)
            self.assertIn("allow-volatile-wal", json.loads(p.stdout.splitlines()[-1])["error"])
            if h.filesystem_type(tmp) in h.VOLATILE_FSTYPES:
                env = FakeEnv(tmp / "e")  # real binary shim so only the filesystem check can refuse
                p = subprocess.run(["bash", str(RUN_SH), "--bin-dir", str(env.bin_dir), "--work-dir", str(env.work_dir)],
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(p.returncode, h.EXIT_REFUSED, p.stderr)
                self.assertIn("volatile filesystem", json.loads(p.stdout.splitlines()[-1])["error"])
                self.assertFalse(env.argv_log.exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
