#!/usr/bin/env python3
"""Unit tests for the `test-upgrade-rollback-format` harness (no server needed).

Includes golden-format tests: the offline inspector must accept the committed rk-raft-store
fixture (`crates/rk-raft-store/tests/format_golden/v2`, written by the Rust store) and reject
every future-version / bit-rot mutation of it. Runs under `PYTHONOPTIMIZE=1` too.
"""

from __future__ import annotations

import base64
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import format_inspect as fi  # noqa: E402
import test_upgrade_rollback as tur  # noqa: E402

FIXTURE = HERE.parent.parent / "crates" / "rk-raft-store" / "tests" / "format_golden" / "v2"


class Crc32cTest(unittest.TestCase):
    def test_rfc3720_vectors(self) -> None:
        self.assertEqual(fi.crc32c(b"123456789"), 0xE3069283)
        self.assertEqual(fi.crc32c(bytes(32)), 0x8A9136AA)
        self.assertEqual(fi.crc32c(b"\xff" * 32), 0x62A8AB43)
        self.assertEqual(fi.crc32c(b""), 0)

    def test_append_is_concatenation(self) -> None:
        data = bytes((i * 13 + 7) & 0xFF for i in range(1000))
        for cut in (0, 1, 7, 500, 1000):
            self.assertEqual(fi.crc32c(data[cut:], fi.crc32c(data[:cut])), fi.crc32c(data))


class GoldenFixtureTest(unittest.TestCase):
    """The Python inspector agrees with the committed bytes the Rust store wrote."""

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="urf-unit-"))
        self.store = self.tmp / "store"
        shutil.copytree(FIXTURE, self.store)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp)

    def test_committed_fixture_is_format_v2_with_recycled_ring_and_checkpoint(self) -> None:
        self.assertTrue((FIXTURE / "wal" / "seg-0000.wal").is_file(), "committed fixture missing")
        rep = fi.inspect_store(self.store)
        self.assertEqual({s.version for s in rep.segments}, {fi.WAL_FORMAT_VERSION})
        self.assertEqual({s.minor for s in rep.segments}, {0})
        self.assertEqual(len(rep.segments) + len(rep.unused_slots), 4)
        self.assertGreater(rep.max_epoch, 4, "ring recycled")
        self.assertEqual([c.version for c in rep.checkpoints], [fi.CHECKPOINT_WRITE_VERSION])
        ck = rep.checkpoints[0]
        self.assertEqual(ck.index, ck.applied_index)
        self.assertLessEqual(rep.first_index, ck.applied_index + 1)
        self.assertGreater(rep.durable_index, ck.applied_index, "WAL tail after the checkpoint")
        self.assertGreater(sum(s.records for s in rep.segments), 0)
        self.assertIn("wal v[2]", rep.summary())

    def test_newest_segment_is_the_highest_epoch(self) -> None:
        rep = fi.inspect_store(self.store)
        newest = max(rep.segments, key=lambda s: s.epoch)
        self.assertEqual(fi.newest_segment_path(self.store).name, newest.name)

    def test_future_major_segment_is_rejected(self) -> None:
        fi.rewrite_segment_header(fi.newest_segment_path(self.store), version=3)
        with self.assertRaisesRegex(fi.FormatError, "segment format version 3"):
            fi.inspect_store(self.store)

    def test_compatible_minor_is_accepted(self) -> None:
        for p in sorted((self.store / "wal").glob("seg-*.wal")):
            if p.read_bytes()[:4] == fi.SEGMENT_MAGIC:
                fi.rewrite_segment_header(p, minor=1)
        rep = fi.inspect_store(self.store)
        self.assertEqual({s.minor for s in rep.segments}, {1})

    def test_bit_rot_in_a_header_is_a_crc_failure(self) -> None:
        fi.rewrite_segment_header(fi.newest_segment_path(self.store), flip_epoch_bit=True, reseal=False)
        with self.assertRaisesRegex(fi.FormatError, "CRC mismatch"):
            fi.inspect_store(self.store)

    def test_future_checkpoint_version_and_flags_are_rejected(self) -> None:
        ck = next((self.store / "ckpt").glob("*.chk"))
        original = ck.read_bytes()
        fi.rewrite_checkpoint_header(ck, version=3)
        with self.assertRaisesRegex(fi.FormatError, "checkpoint version 3"):
            fi.inspect_store(self.store)
        ck.write_bytes(original)
        fi.rewrite_checkpoint_header(ck, flags=0x100)
        with self.assertRaisesRegex(fi.FormatError, "flags 0x100"):
            fi.inspect_store(self.store)
        ck.write_bytes(original)
        raw = bytearray(original)
        raw[20] ^= 1
        ck.write_bytes(bytes(raw))
        with self.assertRaisesRegex(fi.FormatError, "checkpoint CRC mismatch"):
            fi.inspect_store(self.store)

    def test_torn_frame_in_the_live_tail_is_rejected(self) -> None:
        rep = fi.inspect_store(self.store)
        newest = max(rep.segments, key=lambda s: s.epoch)
        path = self.store / "wal" / newest.name
        raw = bytearray(path.read_bytes())
        raw[fi.BLOCK + fi.FRAME_HEADER_LEN] ^= 0xFF  # first payload byte of the first frame
        path.write_bytes(bytes(raw))
        with self.assertRaises(fi.FormatError):
            fi.inspect_store(self.store)

    def test_missing_prefix_is_rejected(self) -> None:
        for ck in (self.store / "ckpt").glob("*.chk"):
            ck.unlink()
        with self.assertRaisesRegex(fi.FormatError, "no checkpoint but WAL starts"):
            fi.inspect_store(self.store)


class ArgsTest(unittest.TestCase):
    def test_n1_defaults_to_n(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RK_URF_BIN_DIR_N1", None)
            a = tur.parse_args(["--bin-dir-n", "/x/rel"])
        self.assertEqual(a.bin_dir_n, pathlib.Path("/x/rel"))
        self.assertEqual(a.bin_dir_n1, pathlib.Path("/x/rel"))
        self.assertEqual((a.wal_segment_mib, a.wal_slots), (1, 3))

    def test_explicit_n1_and_env(self) -> None:
        a = tur.parse_args(["--bin-dir-n", "/a", "--bin-dir-n1", "/b"])
        self.assertEqual((a.bin_dir_n, a.bin_dir_n1), (pathlib.Path("/a"), pathlib.Path("/b")))
        with mock.patch.dict(os.environ, {"RK_URF_BIN_DIR_N": "/e", "RK_URF_WORK_ROOT": "/w"}):
            a = tur.parse_args([])
        self.assertEqual((a.bin_dir_n, a.bin_dir_n1, a.work_root),
                         (pathlib.Path("/e"), pathlib.Path("/e"), pathlib.Path("/w")))

    def test_invalid_geometry_is_rejected(self) -> None:
        with self.assertRaises(tur.GateError):
            tur.parse_args(["--wal-slots", "1"])
        with self.assertRaises(tur.GateError):
            tur.parse_args(["--configmaps", "0"])

    def test_missing_binary_has_build_hint(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(tur.GateError, "cargo build --release"):
                tur.server_binary(pathlib.Path(d))

    def test_check_survives_optimize(self) -> None:
        with self.assertRaises(tur.GateError):
            tur.check(False, "boom")
        tur.check(True, "fine")


def obj(uid: str = "u1", rv: str = "10", data: Any = None, status: Any = None) -> dict[str, Any]:
    o: dict[str, Any] = {"metadata": {"name": "x", "uid": uid, "resourceVersion": rv,
                                      "creationTimestamp": "2026-01-01T00:00:00Z"},
                         "spec": data if data is not None else {"a": 1}}
    if status is not None:
        o["status"] = status
    return o


class CompareTest(unittest.TestCase):
    def test_exact_kinds_require_identical_object(self) -> None:
        self.assertEqual(tur.compare_object("configmap", "p", obj(), obj()), [])
        self.assertIn("uid", tur.compare_object("configmap", "p", obj(), obj(uid="u2"))[0])
        self.assertIn("resourceVersion 11 != 10", tur.compare_object("configmap", "p", obj(), obj(rv="11"))[0])
        self.assertIn("content changed", tur.compare_object("configmap", "p", obj(), obj(data={"a": 2}))[0])

    def test_identity_kinds_allow_status_and_rv_growth_only(self) -> None:
        self.assertEqual(tur.compare_object("deployment", "p", obj(status={"r": 0}),
                                            obj(rv="12", status={"r": 1})), [])
        self.assertTrue(any("regressed" in e for e in
                            tur.compare_object("deployment", "p", obj(rv="12"), obj(rv="11"))))
        self.assertTrue(any("spec" in e for e in
                            tur.compare_object("deployment", "p", obj(), obj(rv="12", data={"a": 9}))))

    def test_state_max_rv(self) -> None:
        st = tur.State(objects={"a": obj(rv="5"), "b": obj(rv="42")})
        self.assertEqual(st.max_rv(), 42)


class FakeWatchClient:
    def __init__(self, events: list[dict[str, Any]]) -> None:
        self.events = events
        self.calls: list[tuple[str, str]] = []

    def watch(self, path: str, rv: str, until: Any, timeout_s: float = 30.0) -> list[dict[str, Any]]:
        self.calls.append((path, rv))
        out: list[dict[str, Any]] = []
        for e in self.events:
            out.append(e)
            if until(out):
                break
        return out


def ev(kind: str, name: str, rv: int) -> dict[str, Any]:
    return {"type": kind, "object": {"metadata": {"name": name, "resourceVersion": str(rv)}}}


class WatchContinuityTest(unittest.TestCase):
    def test_in_order_events_above_the_resume_point_pass(self) -> None:
        c = FakeWatchClient([ev("MODIFIED", "cm-0000", 101), ev("MODIFIED", "cm-0001", 120)])
        tur.check_watch_continuity(c, "t", "100", [("cm-0000", 101), ("cm-0001", 120)])  # type: ignore[arg-type]
        self.assertEqual(c.calls, [(tur.cm_path(), "100")])

    def test_expired_watch_fails(self) -> None:
        c = FakeWatchClient([{"type": "ERROR", "object": {"code": 410, "reason": "Expired"}}])
        with self.assertRaisesRegex(tur.GateError, "watch from resourceVersion 100 failed"):
            tur.check_watch_continuity(c, "t", "100", [("cm-0000", 101)])  # type: ignore[arg-type]

    def test_missing_or_reordered_events_fail(self) -> None:
        c = FakeWatchClient([ev("MODIFIED", "cm-0001", 120)])
        with self.assertRaises(tur.GateError):
            tur.check_watch_continuity(c, "t", "100", [("cm-0000", 101), ("cm-0001", 120)])  # type: ignore[arg-type]
        c = FakeWatchClient([ev("MODIFIED", "cm-0000", 99), ev("MODIFIED", "cm-0001", 120)])
        with self.assertRaises(tur.GateError):
            tur.check_watch_continuity(c, "t", "100", [("cm-0000", 99), ("cm-0001", 120)])  # type: ignore[arg-type]


class MiscTest(unittest.TestCase):
    def test_cm_data_is_deterministic_and_sized(self) -> None:
        a, b = tur.cm_data(3, 5000, "n"), tur.cm_data(3, 5000, "n")
        self.assertEqual(a, b)
        self.assertEqual(len(a["blob"]), 5000)
        self.assertNotEqual(a["blob"], tur.cm_data(3, 5000, "m")["blob"])

    def test_tree_digest_detects_every_change(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "store").mkdir()
            (root / "store" / "f").write_bytes(b"1")
            before = tur.tree_digest(root)
            self.assertEqual(tur.diff_digest(before, tur.tree_digest(root)), [])
            (root / "store" / "f").write_bytes(b"2")
            (root / "new").write_bytes(b"")
            diff = tur.diff_digest(before, tur.tree_digest(root))
            self.assertEqual(len(diff), 2)
            self.assertTrue(any(x.startswith("new:") for x in diff))

    def test_kubeconfig_tls_extracts_files(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            kc = pathlib.Path(d) / "admin.kubeconfig"
            b = lambda s: base64.b64encode(s).decode()  # noqa: E731
            kc.write_text(
                "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + b(b"CA") +
                "\n    server: https://127.0.0.1:16443\n  name: rk\nusers:\n- name: admin\n  user:\n"
                "    client-certificate-data: " + b(b"CRT") + "\n    client-key-data: " + b(b"KEY") + "\n")
            host, port, ca, crt, key = tur.kubeconfig_tls(kc, pathlib.Path(d) / "tls")
            self.assertEqual((host, port), ("127.0.0.1", 16443))
            self.assertEqual((ca.read_bytes(), crt.read_bytes(), key.read_bytes()), (b"CA", b"CRT", b"KEY"))
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_boot_command_is_unprivileged_and_durable(self) -> None:
        a = tur.parse_args(["--bin-dir-n", "/r"])
        boot = tur.Boot("b", pathlib.Path("/r/rustkube-server-single"), pathlib.Path("/d"), 7000,
                        pathlib.Path("/l"), a)
        cmd = boot.command()
        for flag in ("--single-node", "--fake-runtime", "--no-proxy", "--wal-fdatasync", "--no-metrics"):
            self.assertIn(flag, cmd)
        self.assertNotIn("--ephemeral", cmd)
        self.assertNotIn("--allow-volatile-wal", cmd)
        self.assertEqual(cmd[cmd.index("--wal-slots") + 1], "3")
        a.allow_volatile_wal = True
        self.assertIn("--allow-volatile-wal", boot.command())

    def test_faults_cover_future_wal_future_checkpoint_and_rot(self) -> None:
        names = [f.name for f in tur.faults()]
        self.assertEqual(names, ["wal-segment-future-major", "checkpoint-future-version",
                                 "wal-segment-header-bitrot"])
        for f in tur.faults():
            self.assertIn("nothing modified", f.expect)

    def test_faults_mutate_a_copy_of_the_fixture_shaped_data_dir(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            shutil.copytree(FIXTURE / "wal", root / "store" / "wal")
            shutil.copytree(FIXTURE / "ckpt", root / "store" / "checkpoints")
            fi.inspect_store(root / "store")
            for f in tur.faults():
                case = root / f.name
                shutil.copytree(root / "store", case / "store")
                f.mutate(case)
                with self.assertRaises(fi.FormatError):
                    fi.inspect_store(case / "store")

    def test_main_reports_fail_on_gate_error(self) -> None:
        with mock.patch.object(tur, "run", side_effect=tur.GateError("x\ny")):
            with mock.patch("sys.stdout") as out:
                self.assertEqual(tur.main(["--bin-dir-n", "/nope"]), 1)
        self.assertIn("FAIL test-upgrade-rollback-format: x", "".join(c.args[0] for c in out.write.call_args_list))


if __name__ == "__main__":
    unittest.main()
