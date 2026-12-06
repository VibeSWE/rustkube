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
import json
import os
import pathlib
import random
import shutil
import signal
import subprocess
import sys
import tempfile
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
        root.mkdir(exist_ok=True)
        self.bin_dir.mkdir()
        self.work_dir.mkdir()
        shim = self.bin_dir / h.SERVER_BIN
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_SERVER}" "$@"\n')
        shim.chmod(0o755)

    def run(self, extra: list[str], faults: dict[str, Any] | None = None, fs: str = "ext4") -> tuple[int, dict[str, Any]]:
        env = {
            "FAKE_RK_FAULTS": json.dumps(faults or {}),
            "FAKE_RK_ARGV_LOG": str(self.argv_log),
            "CRASH_POWERLOSS_HARNESS": str(HARNESS_PATH),
        }
        argv = ["--bin-dir", str(self.bin_dir), "--work-dir", str(self.work_dir), "--report-out", str(self.report), *FAST, *extra]
        with open(os.devnull, "w") as devnull, mock.patch.dict(os.environ, env), contextlib.redirect_stderr(devnull):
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


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------


def obj_for(kind: str, name: str, gen: int, uid: str, rv: int, seed: int = 1) -> dict[str, Any]:
    o = h.build_object(kind, "ns", name, gen, random.Random(seed))
    o["metadata"].update(uid=uid, resourceVersion=str(rv))
    return o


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
            o2["metadata"].update(uid="u", resourceVersion="9", generation=4)
            o2["metadata"]["annotations"]["deployment.kubernetes.io/revision"] = "2"
            o2["status"] = {"x": 1}
            self.assertEqual(h.content_digest(kind, o2), d, kind)
            o2["metadata"]["annotations"][h.PAYLOAD_ANNOTATION] = "other"
            self.assertNotEqual(h.content_digest(kind, o2), d, kind)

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
        self.assertEqual(list(env.work_dir.iterdir()), [], "run dir must be removed")

    def test_all_scenarios_pass(self) -> None:
        with fake_env() as env:
            code, rep = env.run(["--kill-cycles", "3"])
            self.assertEqual(code, h.EXIT_PASS, diag(rep))
            self.assertTrue(rep["passed"])
            self.assertEqual(json.loads(env.report.read_text())["passed"], True)
            sc = rep["scenarios"]
            self.assertEqual(list(sc), list(h.SCENARIOS))
            k = sc["kill"]
            self.assertEqual(k["kill_cycles"], 3)
            self.assertEqual(k["lost_acknowledged_writes"], 0)
            self.assertGreaterEqual(k["total_acks"], 3 * 8)
            self.assertTrue(all(c["exit_status"] == -signal.SIGKILL and c["wal_lock_free"] and not c["orphan_pids"] for c in k["cycles"]))
            self.assertEqual(sc["watch"]["sigterm_exit_status"], 0)
            self.assertTrue(sc["watch"]["crud_ok"])
            self.assertEqual(sc["torn-tail"]["injection"]["detected_as"], "bad-crc")
            self.assertEqual(sc["torn-tail"]["restart"], "ready")
            self.assertEqual(sc["midfile"]["verdict"], "refused-startup")
            self.assertTrue(sc["midfile"]["disk_untouched"])
            self.assertEqual(rep["server_identity"]["gitCommit"], "rustkube")
            ec = rep["exit_criteria"]
            self.assertEqual((ec["no_acknowledged_write_lost"], ec["injected_crashes"], ec["target_met"]), (True, 5, False))
            argvs = env.argvs()
            self.assertGreaterEqual(len(argvs), 3 + 1 + 2 + 3)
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
            self.assertTrue(any("list RV regressed" in f for f in scen(rep, "kill")["failures"]))
            self.assertClean(env)

    def test_corrupted_content_and_uid_fail(self) -> None:
        for fault, needle in (("corrupt_content", h.VERDICT_CONTENT), ("uid_change", h.VERDICT_UID)):
            with fake_env() as env:
                code, rep = env.run(["--scenarios", "kill"], {fault: True})
                self.assertEqual(code, h.EXIT_FAIL, (fault, diag(rep)))
                self.assertTrue(any(needle in f for f in scen(rep, "kill")["failures"]), (fault, scen(rep, "kill")["failures"]))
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
