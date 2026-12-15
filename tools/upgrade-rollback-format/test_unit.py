#!/usr/bin/env python3
"""Unit tests for the `test-upgrade-rollback-format` harness (no server needed).

Includes golden-format tests: the offline inspector must accept the committed rk-raft-store
fixture (`crates/rk-raft-store/tests/format_golden/v2`, written by the Rust store) and reject
every future-version / bit-rot mutation of it. Runs under `PYTHONOPTIMIZE=1` too.
"""

from __future__ import annotations

import ast
import base64
import io
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import format_inspect as fi  # noqa: E402
import test_upgrade_rollback as tur  # noqa: E402
import test_mixed_quorum as tmq  # noqa: E402

FIXTURE = HERE.parent.parent / "crates" / "rk-raft-store" / "tests" / "format_golden" / "v2"


def run_mocked_gate(root: pathlib.Path, extra: list[str], write_hook: Any = None) -> tuple[int, pathlib.Path]:
    """Runs `tur.main` through a fully mocked single-node pass (`PASS_SCOPED`) with `--keep`,
    routing every report write through `write_hook(dest, report, real_write)` when given.
    Returns `(exit_code, work_dir)`."""
    fake_bin = root / tur.SERVER_BIN
    fake_bin.write_text("#!/bin/sh\necho rustkube-test\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    work_root = root / "work-root"
    fake_client = mock.MagicMock()
    fake_client.ok.return_value = {
        "metadata": {"name": "cm", "resourceVersion": "50"},
        "spec": {"color": "blue"},
    }
    ck = [fi.Checkpoint("checkpoint-00000000000000000005.chk", 5, 2, 0, 1, 5, 5, 0, 1, 64)]
    reps = [
        fi.StoreReport(
            segments=[fi.Segment("seg-0000.wal", 0, 2, 0, 10, 1, 1, 4096, 1, last, term, last + 1)],
            unused_slots=[],
            checkpoints=ck,
        )
        for last, term in ((10, 2), (20, 3), (30, 4), (30, 4))
    ]
    states = [
        tur.State(objects={"/a": obj(rv=rv)}, kinds={"/a": "configmap"}, crd=True)
        for rv in ("10", "20", "30")
    ]
    real_write = tur.atomic_write_json

    def write(dest: pathlib.Path, report: dict[str, Any]) -> None:
        if write_hook is None:
            real_write(dest, report)
        else:
            write_hook(dest, report, real_write)

    with (
        mock.patch.object(tur, "binary_identity", return_value={"path": str(fake_bin), "version": "0.1", "sha256": "a" * 64}),
        mock.patch.object(tur.Boot, "start"),
        mock.patch.object(tur.Boot, "wait_ready", return_value=fake_client),
        mock.patch.object(tur.Boot, "stop_clean"),
        mock.patch.object(tur.Boot, "kill", return_value=[]),
        mock.patch.object(tur, "crd_api_served", return_value=True),
        mock.patch.object(tur, "populate"),
        mock.patch.object(tur, "list_rv", side_effect=["9", "19"]),
        mock.patch.object(tur, "bump_configmap", side_effect=[10, 15, 20, 25]),
        mock.patch.object(tur, "capture", side_effect=states),
        mock.patch.object(tur, "verify_state"),
        mock.patch.object(tur, "check_watch_continuity"),
        mock.patch.object(tur, "inspect", side_effect=reps),
        mock.patch.object(tur, "run_negative", return_value=[]),
        mock.patch.object(tur, "run_compatible_minor", return_value={"minor": 1, "objects": 1}),
        mock.patch.object(tur, "find_leaked_mounts", return_value=[]),
        mock.patch.object(tur, "atomic_write_json", side_effect=write),
        mock.patch("sys.stdout", io.StringIO()),
    ):
        rc = tur.main(["--bin-dir-n", str(root), "--work-root", str(work_root), "--keep", *extra])
    work_dirs = sorted(work_root.glob("run-*"))
    if len(work_dirs) != 1:
        raise AssertionError(f"expected exactly one kept work dir, got {work_dirs}")
    return rc, work_dirs[0]


def no_pass_on_disk(path: pathlib.Path) -> bool:
    """True when `path` is absent or holds no passing verdict anywhere in its bytes."""
    if not path.exists():
        return True
    text = path.read_text(encoding="utf-8")
    return "PASS_SCOPED" not in text and json.loads(text)["result"] not in ("PASS", "PASS_SCOPED")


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
        future = fi.WAL_FORMAT_VERSION_LARGE + 1
        fi.rewrite_segment_header(fi.newest_segment_path(self.store), version=future)
        with self.assertRaisesRegex(fi.FormatError, f"segment format version {future}"):
            fi.inspect_store(self.store)

    def test_large_frame_segment_header_is_accepted(self) -> None:
        newest = fi.newest_segment_path(self.store)
        fi.rewrite_segment_header(newest, version=fi.WAL_FORMAT_VERSION_LARGE)
        rep = fi.inspect_store(self.store)
        self.assertIn(fi.WAL_FORMAT_VERSION_LARGE, {s.version for s in rep.segments})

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

    def test_flags_one_missing_ttl_table_is_rejected_and_valid_accepted(self) -> None:
        import struct

        ck = next((self.store / "ckpt").glob("*.chk"))
        original = ck.read_bytes()

        # Setting flags=1 without a TTL table and resealing CRC must fail closed.
        fi.rewrite_checkpoint_header(ck, flags=1)
        with self.assertRaisesRegex(fi.FormatError, "TTL"):
            fi.inspect_store(self.store)

        # Appending a valid TTL table (1 record: entry index 0, ttl 60s) with flags=1
        # and resealing CRC must be accepted.
        body = bytearray(original[:-4])
        struct.pack_into("<H", body, 6, 1)
        body += struct.pack("<QQI", 1, 0, 60)
        valid_flags1 = bytes(body) + struct.pack("<I", fi.crc32c(bytes(body)))
        ck.write_bytes(valid_flags1)
        rep = fi.inspect_store(self.store)
        self.assertEqual([c.flags for c in rep.checkpoints], [1])

        # Trailing byte after a valid TTL table must be rejected.
        bad_trail = bytes(body) + b"\x00"
        ck.write_bytes(bad_trail + struct.pack("<I", fi.crc32c(bad_trail)))
        with self.assertRaisesRegex(fi.FormatError, "trailing"):
            fi.inspect_store(self.store)

        # Zero TTL duration in a TTL record must be rejected.
        bad_zero = bytearray(original[:-4])
        struct.pack_into("<H", bad_zero, 6, 1)
        bad_zero += struct.pack("<QQI", 1, 0, 0)
        ck.write_bytes(bytes(bad_zero) + struct.pack("<I", fi.crc32c(bytes(bad_zero))))
        with self.assertRaisesRegex(fi.FormatError, "TTL"):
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

    def test_bit_rot_in_version_byte_reports_crc_mismatch(self) -> None:
        seg = fi.newest_segment_path(self.store)
        raw = bytearray(seg.read_bytes())
        raw[4] ^= 0x04  # corrupts version byte without resealing CRC
        seg.write_bytes(bytes(raw))
        with self.assertRaisesRegex(fi.FormatError, "CRC mismatch"):
            fi.inspect_store(self.store)

    def test_symlinks_in_store_are_rejected(self) -> None:
        seg = fi.newest_segment_path(self.store)
        target = self.tmp / "outside.wal"
        shutil.copyfile(seg, target)
        seg.unlink()
        seg.symlink_to(target)
        with self.assertRaisesRegex(fi.FormatError, "unexpected WAL directory entry"):
            fi.inspect_store(self.store)

        shutil.rmtree(self.store)
        shutil.copytree(FIXTURE, self.store)
        ck = next((self.store / "ckpt").glob("*.chk"))
        ck_target = self.tmp / "outside.chk"
        shutil.copyfile(ck, ck_target)
        ck.unlink()
        ck.symlink_to(ck_target)
        with self.assertRaisesRegex(fi.FormatError, "unexpected checkpoint directory entry"):
            fi.inspect_store(self.store)

    def test_store_root_symlink_is_rejected_by_inspector(self) -> None:
        store_link = self.tmp / "store-link"
        store_link.symlink_to(self.store)
        with self.assertRaisesRegex(fi.FormatError, "missing or symlink"):
            fi.inspect_store(store_link)
        with self.assertRaisesRegex(fi.FormatError, "missing or symlink"):
            fi.newest_segment_path(store_link)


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
            with self.assertRaisesRegex(tur.GateError, "tools/lib/build-rk.sh --default-profile gate"):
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


class GateHardeningTest(unittest.TestCase):
    def test_no_assert_statements_in_gate_or_inspector(self) -> None:
        for rel in ("test_upgrade_rollback.py", "format_inspect.py"):
            tree = ast.parse((HERE / rel).read_text(encoding="utf-8"), filename=rel)
            asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(asserts, [], f"{rel} contains assert statements at lines {asserts}")

    def test_help_survives_pythonoptimize_2(self) -> None:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf), self.assertRaises(SystemExit) as cm:
            tur.parse_args(["--help"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("test-upgrade-rollback-format", buf.getvalue())

    def test_counts_for_gate_false_for_single_node_and_allow_no_crd_api(self) -> None:
        base = tur.parse_args(["--bin-dir-n", "/r"])
        counts, reasons = tur.gate_eligibility(base, crd_served=True)
        self.assertFalse(counts)
        self.assertTrue(any("three-node-ha" in r for r in reasons))

        no_crd = tur.parse_args(["--bin-dir-n", "/r", "--allow-no-crd-api"])
        counts, reasons = tur.gate_eligibility(no_crd, crd_served=False)
        self.assertFalse(counts)
        self.assertTrue(any("three-node-ha" in r for r in reasons))
        self.assertTrue(any("crd-api-not-served" in r for r in reasons))

        skip_neg = tur.parse_args(["--bin-dir-n", "/r", "--skip-negative", "--allow-volatile-wal"])
        counts, reasons = tur.gate_eligibility(skip_neg, crd_served=True)
        self.assertFalse(counts)
        self.assertTrue(any("skip-negative" in r for r in reasons))
        self.assertTrue(any("allow-volatile-wal" in r for r in reasons))

    def test_atomic_write_json_mode_0600_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            out = root / "report.json"
            tur.atomic_write_json(out, {"gate": tur.GATE, "counts_for_gate": False})
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["counts_for_gate"], False)
            # Atomic overwrite keeps 0600 and leaves no leftover temp files.
            tur.atomic_write_json(out, {"gate": tur.GATE, "counts_for_gate": False, "v": 2})
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
            self.assertEqual([p.name for p in root.iterdir()], ["report.json"])

            # Symlink target is refused without modifying target.
            victim = root / "victim.txt"
            victim.write_text("untouched", encoding="utf-8")
            link = root / "report-link.json"
            link.symlink_to(victim)
            with self.assertRaisesRegex(tur.GateError, "symlink"):
                tur.atomic_write_json(link, {"x": 1})
            self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")

            # Symlink parent directory is refused.
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "dir-link"
            link_dir.symlink_to(real_dir)
            with self.assertRaisesRegex(tur.GateError, "symlink"):
                tur.atomic_write_json(link_dir / "report.json", {"x": 1})
            self.assertEqual(list(real_dir.iterdir()), [])

    def test_find_leaked_mounts_detects_child_mounts_and_unescapes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d).resolve()
            work = root / "run-1"
            work.mkdir()
            mi = root / "mountinfo"
            mi.write_text(
                f"10 1 0:20 / / rw - ext4 /dev/sda1 rw\n"
                f"11 10 0:21 / {work}/overlay\\040dir rw - overlay overlay rw\n"
                f"12 10 0:22 / {root}/run-10/other rw - tmpfs tmpfs rw\n",
                encoding="utf-8",
            )
            self.assertEqual(tur.find_leaked_mounts(work, mountinfo=mi), [f"{work}/overlay dir"])

    def test_signal_handler_unwinds_and_kills_server_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            args = tur.parse_args(["--bin-dir-n", d])
            boot = tur.Boot("sig", pathlib.Path(sys.executable), root / "data", 0, root / "sig.log", args)
            boot.proc = subprocess.Popen(
                [sys.executable, "-c",
                 "import subprocess, sys, time; "
                 "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                 "time.sleep(60)"],
                start_new_session=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            pgid = boot.proc.pid
            self.assertTrue(tur.pgrp_alive(pgid))
            caught: list[int] = []
            try:
                with tur.install_signal_handlers():
                    os.kill(os.getpid(), signal.SIGTERM)
            except tur.SignalInterrupt as e:
                caught.append(e.signum)
            finally:
                errs = boot.kill()
            self.assertEqual(caught, [int(signal.SIGTERM)])
            self.assertEqual(errs, [])
            self.assertFalse(tur.pgrp_alive(pgid))

    def test_main_returns_128_plus_signal_on_interrupt(self) -> None:
        with mock.patch.object(tur, "run", side_effect=tur.SignalInterrupt(int(signal.SIGTERM))):
            with mock.patch("sys.stdout") as out:
                rc = tur.main(["--bin-dir-n", "/nope"])
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertIn("FAIL test-upgrade-rollback-format", "".join(c.args[0] for c in out.write.call_args_list))

    def test_main_exits_nonzero_on_incomplete_and_zero_on_pass_scoped(self) -> None:
        fake_report = {
            "result": "INCOMPLETE",
            "counts_for_gate": False,
            "crd": "not-served",
            "binaries": {"n": {"sha256": "a" * 64}, "n1": {"sha256": "b" * 64}},
        }
        with mock.patch.object(tur, "run", return_value=fake_report), mock.patch("sys.stdout"):
            self.assertEqual(tur.main(["--bin-dir-n", "/nope"]), 1)

        scoped = dict(fake_report, result="PASS_SCOPED", crd="served")
        buf = io.StringIO()
        with mock.patch.object(tur, "run", return_value=scoped), mock.patch("sys.stdout", buf):
            self.assertEqual(tur.main(["--bin-dir-n", "/nope"]), 0)
        self.assertIn("PASS_SCOPED test-upgrade-rollback-format", buf.getvalue())
        self.assertIn("counts_for_gate=false", buf.getvalue())

    def test_boot_kill_fails_closed_when_pgrp_survives(self) -> None:
        args = tur.parse_args(["--bin-dir-n", "/r"])
        boot = tur.Boot("stuck", pathlib.Path("/bin/true"), pathlib.Path("/d"), 0, pathlib.Path("/l"), args)
        fake_proc = mock.MagicMock()
        fake_proc.pid = 999999
        fake_proc.poll.return_value = 0
        boot.proc = fake_proc
        with (
            mock.patch.object(tur, "pgrp_alive", return_value=True),
            mock.patch("os.killpg"),
            mock.patch("time.sleep"),
            mock.patch("time.monotonic", side_effect=[0.0, 10.0]),
        ):
            errs = boot.kill()
        self.assertTrue(any("still alive" in e for e in errs), f"expected surviving pgrp error, got {errs}")

    def test_run_refuses_symlink_report_out_before_booting(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            victim = root / "victim"
            victim.write_text("keep", encoding="utf-8")
            link = root / "report.json"
            link.symlink_to(victim)
            args = tur.parse_args(["--bin-dir-n", d, "--report-out", str(link)])
            with self.assertRaisesRegex(tur.GateError, "symlink"):
                tur.run(args)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_find_leaked_mounts_fails_closed_on_missing_or_unreadable_mountinfo(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            with self.assertRaisesRegex(tur.GateError, "mount table"):
                tur.find_leaked_mounts(root, mountinfo=root / "does-not-exist")
            # A directory path is not a readable mountinfo file.
            with self.assertRaisesRegex(tur.GateError, "mount table"):
                tur.find_leaked_mounts(root, mountinfo=root)
            mi = root / "mountinfo"
            mi.write_text("10 1 0:20 / / rw - ext4 /dev/sda1 rw\n", encoding="utf-8")
            with mock.patch.object(pathlib.Path, "read_text", side_effect=PermissionError("EACCES")):
                with self.assertRaisesRegex(tur.GateError, "cannot read mount table"):
                    tur.find_leaked_mounts(root, mountinfo=mi)

    def test_safe_rmtree_retains_directory_on_leaked_mount_or_unreadable_mountinfo(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d).resolve()
            target = root / "copy"
            target.mkdir()
            sentinel = target / "keep.txt"
            sentinel.write_text("intact", encoding="utf-8")
            mi = root / "mountinfo"
            mi.write_text(
                f"10 1 0:20 / / rw - ext4 /dev/sda1 rw\n"
                f"11 10 0:21 / {target}/bind rw - ext4 /dev/sda2 rw\n",
                encoding="utf-8",
            )
            with mock.patch("shutil.rmtree") as mock_rm:
                with self.assertRaisesRegex(tur.GateError, "leaked mounts"):
                    tur.safe_rmtree(target, mountinfo=mi)
                mock_rm.assert_not_called()
            self.assertTrue(sentinel.is_file())

            with mock.patch("shutil.rmtree") as mock_rm:
                with self.assertRaisesRegex(tur.GateError, "mount table"):
                    tur.safe_rmtree(target, mountinfo=root / "missing-mountinfo")
                mock_rm.assert_not_called()
            self.assertTrue(sentinel.is_file())

    def test_negative_and_compat_minor_never_rmtree_when_mount_check_fails(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            final_dir = root / "final"
            shutil.copytree(FIXTURE / "wal", final_dir / "store" / "wal")
            shutil.copytree(FIXTURE / "ckpt", final_dir / "store" / "checkpoints")
            args = tur.parse_args(["--bin-dir-n", d])
            work = root / "work"
            work.mkdir()
            refusal_msg = "unsupported-format newer RustKube format v3 nothing modified"
            for side_effect in (
                lambda p, **kw: [f"{p}/bind"],
                tur.GateError("cannot read mount table"),
            ):
                neg_work = root / f"work-neg-{id(side_effect)}"
                neg_work.mkdir()
                with (
                    mock.patch.object(tur.Boot, "run_expect_refusal", return_value=(1, refusal_msg)),
                    mock.patch.object(tur, "find_leaked_mounts", side_effect=side_effect),
                    mock.patch("shutil.rmtree") as mock_rm,
                ):
                    with self.assertRaises(tur.GateError):
                        tur.run_negative(args, pathlib.Path("/bin/false"), final_dir, neg_work, 0)
                    mock_rm.assert_not_called()
                self.assertTrue((neg_work / "neg-wal-segment-future-major").is_dir())

                compat_work = root / f"work-compat-{id(side_effect)}"
                compat_work.mkdir()
                with (
                    mock.patch.object(tur.Boot, "start"),
                    mock.patch.object(tur.Boot, "wait_ready", return_value=mock.MagicMock()),
                    mock.patch.object(tur.Boot, "stop_clean"),
                    mock.patch.object(tur.Boot, "kill", return_value=[]),
                    mock.patch.object(tur, "verify_state"),
                    mock.patch.object(tur, "find_leaked_mounts", side_effect=side_effect),
                    mock.patch("shutil.rmtree") as mock_rm,
                ):
                    with self.assertRaises(tur.GateError):
                        tur.run_compatible_minor(
                            args, pathlib.Path("/bin/false"), final_dir, compat_work, 0, tur.State()
                        )
                    mock_rm.assert_not_called()
                self.assertTrue((compat_work / "compat-minor").is_dir())

    def test_report_out_agrees_with_exit_status_on_cleanup_failure(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            fake_bin = root / tur.SERVER_BIN
            fake_bin.write_text("#!/bin/sh\necho rustkube-test\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            work_root = root / "work-root"
            report_out = root / "final-report.json"

            fake_client = mock.MagicMock()
            fake_client.ok.return_value = {
                "metadata": {"name": "cm", "resourceVersion": "50"},
                "spec": {"color": "blue"},
            }
            rep1 = fi.StoreReport(
                segments=[fi.Segment("seg-0000.wal", 0, 2, 0, 10, 1, 1, 4096, 1, 10, 2, 11)],
                unused_slots=[],
                checkpoints=[fi.Checkpoint("checkpoint-00000000000000000005.chk", 5, 2, 0, 1, 5, 5, 0, 1, 64)],
            )
            rep2 = fi.StoreReport(
                segments=[fi.Segment("seg-0000.wal", 0, 2, 0, 10, 1, 1, 4096, 1, 20, 3, 21)],
                unused_slots=[],
                checkpoints=rep1.checkpoints,
            )
            rep3 = fi.StoreReport(
                segments=[fi.Segment("seg-0000.wal", 0, 2, 0, 10, 1, 1, 4096, 1, 30, 4, 31)],
                unused_slots=[],
                checkpoints=rep1.checkpoints,
            )
            state1 = tur.State(objects={"/a": obj(rv="10")}, kinds={"/a": "configmap"}, crd=True)
            state2 = tur.State(objects={"/a": obj(rv="20")}, kinds={"/a": "configmap"}, crd=True)
            state3 = tur.State(objects={"/a": obj(rv="30")}, kinds={"/a": "configmap"}, crd=True)

            buf = io.StringIO()
            with (
                mock.patch.object(tur, "binary_identity", return_value={"path": str(fake_bin), "version": "0.1", "sha256": "a" * 64}),
                mock.patch.object(tur.Boot, "start"),
                mock.patch.object(tur.Boot, "wait_ready", return_value=fake_client),
                mock.patch.object(tur.Boot, "stop_clean"),
                mock.patch.object(tur.Boot, "kill", return_value=[]),
                mock.patch.object(tur, "crd_api_served", return_value=True),
                mock.patch.object(tur, "populate"),
                mock.patch.object(tur, "list_rv", side_effect=["9", "19"]),
                mock.patch.object(tur, "bump_configmap", side_effect=[10, 15, 20, 25]),
                mock.patch.object(tur, "capture", side_effect=[state1, state2, state3]),
                mock.patch.object(tur, "verify_state"),
                mock.patch.object(tur, "check_watch_continuity"),
                mock.patch.object(tur, "inspect", side_effect=[rep1, rep2, rep3, rep3]),
                mock.patch.object(tur, "run_negative", return_value=[]),
                mock.patch.object(tur, "run_compatible_minor", return_value={"minor": 1, "objects": 1}),
                mock.patch.object(tur, "find_leaked_mounts", return_value=["/leaked/bind"]),
                mock.patch("sys.stdout", buf),
            ):
                rc = tur.main([
                    "--bin-dir-n", str(root),
                    "--work-root", str(work_root),
                    "--report-out", str(report_out),
                ])
            self.assertEqual(rc, 1)
            self.assertTrue(report_out.is_file(), "--report-out must be written after teardown")
            persisted = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(persisted["result"], "FAIL")
            self.assertFalse(persisted["counts_for_gate"])
            self.assertTrue(any("leaked mounts" in e for e in persisted.get("cleanup_errors", [])))
            work_report = pathlib.Path(persisted["work_dir"]) / "report.json"
            self.assertTrue(work_report.is_file())
            self.assertEqual(json.loads(work_report.read_text(encoding="utf-8"))["result"], "FAIL")

    def test_mocked_gate_baseline_passes_scoped_with_keep(self) -> None:
        # Positive control for the publication tests below: unhooked run is PASS_SCOPED.
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            report_out = root / "final-report.json"
            rc, work = run_mocked_gate(root, ["--report-out", str(report_out)])
            self.assertEqual(rc, 0)
            for path in (report_out, work / "report.json"):
                self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["result"], "PASS_SCOPED")

    def test_sigterm_during_final_report_publication_fails_and_persists_no_pass(self) -> None:
        # SIGTERM delivered while writing the 1st (`--report-out`) or 2nd (work-dir) report:
        # the gate must exit 128+SIGTERM and NO report file may keep PASS_SCOPED.
        for trigger_at in (0, 1):
            with self.subTest(trigger_at=trigger_at), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                report_out = root / "final-report.json"
                calls: list[pathlib.Path] = []

                def hook(dest: pathlib.Path, report: dict[str, Any], real: Any) -> None:
                    if len(calls) == trigger_at:
                        os.kill(os.getpid(), signal.SIGTERM)
                    calls.append(dest)
                    real(dest, report)

                rc, work = run_mocked_gate(root, ["--report-out", str(report_out)], hook)
                self.assertEqual(rc, 128 + int(signal.SIGTERM))
                self.assertEqual(rc, 143)
                self.assertGreaterEqual(len(calls), 2, "both reports must have been published")
                for path in (report_out, work / "report.json"):
                    self.assertTrue(path.is_file(), f"{path} must hold the FAIL verdict")
                    self.assertTrue(no_pass_on_disk(path), f"{path} kept a passing verdict")
                    persisted = json.loads(path.read_text(encoding="utf-8"))
                    self.assertEqual(persisted["result"], "FAIL")
                    self.assertFalse(persisted["counts_for_gate"])
                    self.assertIn("signal", persisted["error"])

    def test_report_write_failure_with_keep_never_leaves_pass_in_work_report(self) -> None:
        # Injected write failure on `--report-out` (written first) or on the work-dir copy
        # (written after `--report-out` already holds PASS_SCOPED): exit 1, and no report
        # file anywhere may keep PASS_SCOPED.
        for fail_on in ("report-out", "work"):
            with self.subTest(fail_on=fail_on), tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                report_out = root / "final-report.json"
                failed: list[pathlib.Path] = []

                def hook(dest: pathlib.Path, report: dict[str, Any], real: Any) -> None:
                    is_target = dest == report_out if fail_on == "report-out" else dest.parent != root
                    if is_target and not failed:
                        failed.append(dest)
                        raise tur.GateError(f"failed to write report {dest}: [Errno 28] ENOSPC")
                    real(dest, report)

                rc, work = run_mocked_gate(root, ["--report-out", str(report_out)], hook)
                self.assertEqual(rc, 1)
                self.assertEqual(len(failed), 1)
                work_report = work / "report.json"
                self.assertTrue(no_pass_on_disk(work_report))
                self.assertTrue(no_pass_on_disk(report_out))
                if fail_on == "report-out":
                    self.assertTrue(work_report.is_file(), "--keep must retain work/report.json")
                    self.assertNotIn("PASS_SCOPED", work_report.read_text(encoding="utf-8"))
                    self.assertFalse(report_out.exists())
                    evidence = work_report
                else:
                    self.assertFalse(work_report.exists())
                    self.assertTrue(report_out.is_file(), "published PASS must be downgraded, not lost")
                    evidence = report_out
                persisted = json.loads(evidence.read_text(encoding="utf-8"))
                self.assertEqual(persisted["result"], "FAIL")
                self.assertFalse(persisted["counts_for_gate"])
                self.assertTrue(any("ENOSPC" in e for e in persisted.get("cleanup_errors", [])))

    def test_signal_during_boot_start_and_second_signal_during_kill_exits_pgrp(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            args = tur.parse_args(["--bin-dir-n", d])
            boot = tur.Boot("sig-start", pathlib.Path(sys.executable), root / "data", 0, root / "sig.log", args)
            child_cmd = [
                sys.executable, "-c",
                "import subprocess, sys, time; "
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                "time.sleep(60)",
            ]
            real_popen = subprocess.Popen
            real_killpg = os.killpg
            spawned_pgid: list[int] = []
            second_signal_sent = False

            def popen_with_sigterm(cmd: Any, *pargs: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
                proc = real_popen(child_cmd, *pargs, **kwargs)
                spawned_pgid.append(proc.pid)
                # Deliver SIGTERM AFTER child exists but BEFORE `boot.proc = ...` completes.
                os.kill(os.getpid(), signal.SIGTERM)
                return proc

            def killpg_with_second_sigterm(pgid: int, sig: int) -> None:
                nonlocal second_signal_sent
                if not second_signal_sent:
                    second_signal_sent = True
                    os.kill(os.getpid(), signal.SIGTERM)
                real_killpg(pgid, sig)

            caught: list[int] = []
            kill_errs: list[str] = ["not-run"]
            with (
                mock.patch.object(subprocess, "Popen", side_effect=popen_with_sigterm),
                mock.patch.object(os, "killpg", side_effect=killpg_with_second_sigterm),
                tur.install_signal_handlers(),
            ):
                try:
                    boot.start()
                except tur.SignalInterrupt as e:
                    caught.append(e.signum)
                finally:
                    kill_errs = boot.kill()

            self.assertEqual(caught, [int(signal.SIGTERM)])
            self.assertTrue(second_signal_sent)
            self.assertIsNotNone(boot.proc)
            self.assertEqual(len(spawned_pgid), 1)
            self.assertEqual(boot.proc.pid, spawned_pgid[0])  # type: ignore[union-attr]
            self.assertEqual(kill_errs, [])
            self.assertFalse(tur.pgrp_alive(spawned_pgid[0]))

    def test_store_root_symlink_cannot_mutate_source_store(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            src_store = root / "real-store"
            shutil.copytree(FIXTURE / "wal", src_store / "wal")
            shutil.copytree(FIXTURE / "ckpt", src_store / "checkpoints")
            before_src = tur.tree_digest(src_store)

            final_dir = root / "final"
            final_dir.mkdir()
            (final_dir / "store").symlink_to(src_store)

            args = tur.parse_args(["--bin-dir-n", d])
            work = root / "work"
            work.mkdir()

            with self.assertRaisesRegex(tur.GateError, "symlink"):
                tur.run_negative(args, pathlib.Path("/bin/false"), final_dir, work, 0)
            self.assertEqual(tur.tree_digest(src_store), before_src)

            with self.assertRaisesRegex(tur.GateError, "symlink"):
                tur.run_compatible_minor(
                    args, pathlib.Path("/bin/false"), final_dir, work, 0, tur.State()
                )
            self.assertEqual(tur.tree_digest(src_store), before_src)

            # Direct fault mutation against a copied data-dir with store-root symlink also refuses.
            direct_copy = root / "direct-copy"
            tur.copy_data_dir(final_dir, direct_copy)
            for f in tur.faults():
                with self.assertRaisesRegex(tur.GateError, "symlink"):
                    f.mutate(direct_copy)
            self.assertEqual(tur.tree_digest(src_store), before_src)


class MixedQuorumTest(unittest.TestCase):
    """`test_mixed_quorum.py` verdict logic and its credit in the single-node gate."""

    BINS = {"n": {"sha256": "a" * 64}, "n1": {"sha256": "b" * 64}}

    def test_legacy_n_must_still_refuse_v3(self) -> None:
        args = tmq.parse_args(["--bin-dir-n", "/old", "--bin-dir-n1", "/new"])
        proof = tmq.Proof(mock.Mock(), {}, args)
        with mock.patch.object(proof, "refuses_on_n") as refuse:
            self.assertIs(proof.check_v3_on_n(2, 30), refuse.return_value)
            refuse.assert_called_once_with(2, 30)

    def test_v3_reader_must_serve_acknowledged_writes_on_every_voter(self) -> None:
        args = tmq.parse_args(["--bin-dir-n", "/new", "--bin-dir-n1", "/new", "--n-reads-v3"])
        q = mock.Mock()
        proof = tmq.Proof(q, {}, args)
        proof.acked["example"] = tmq.digest("original")
        q.req.return_value = (200, b'{"data":{"v":"original"}}')
        self.assertIsNone(proof.check_v3_on_n(2, 30))
        q.start.assert_called_once_with(2, "n")
        q.wait_ready.assert_called_once_with([1, 2, 3], 30)
        self.assertEqual([call.args[0] for call in q.req.call_args_list], [1, 2, 3])
        q.stop_clean.assert_called_once_with(2)
        q.req.return_value = (200, b'{"data":{"v":"changed"}}')
        with self.assertRaisesRegex(tmq.GateError, "differs on voter"):
            proof.check_v3_on_n(2, 30)

    def passing(self) -> dict[str, Any]:
        return {"gate": tur.GATE, "scope": tmq.SCOPE, "result": "PASS",
                "binaries": self.BINS, "phases_completed": list(tmq.REQUIRED_PHASES),
                "v3_segment_observed": True, "mixed_large_write_safe": True,
                "rc": {k: {"verified": True, "profile": "release"} for k in ("n", "n1")}}

    def test_eligibility_requires_every_condition(self) -> None:
        self.assertEqual(tmq.eligibility(self.passing(), volatile_wal=False), (True, []))
        cases = {
            "same binary": {"binaries": {"n": self.BINS["n"], "n1": self.BINS["n"]}},
            "phases not completed": {"phases_completed": ["p0", "p1"]},
            "no format-v3": {"v3_segment_observed": False},
            "F-022": {"mixed_large_write_safe": False},
            "not PASS": {"result": "FAIL"},
            "n binaries not verified": {"rc": {"n1": {"verified": True, "profile": "release"}}},
            "n1 binaries not verified": {"rc": {"n": {"verified": True, "profile": "release"},
                                                "n1": {"verified": False}}},
            "iteration run": {"rc": {}},
        }
        for needle, change in cases.items():
            counts, reasons = tmq.eligibility({**self.passing(), **change}, volatile_wal=False)
            self.assertFalse(counts, needle)
            self.assertTrue(any(needle in r for r in reasons), (needle, reasons))
        counts, reasons = tmq.eligibility(self.passing(), volatile_wal=True)
        self.assertFalse(counts)
        self.assertTrue(any("allow-volatile-wal" in r for r in reasons))

    def test_gate_profile_ci_report_never_counts(self) -> None:
        """A PASS from gate-profile CI builds (no RC manifest) must not claim gate credit."""
        ci = {**self.passing(), "rc": {k: tmq.rc_binding(None, pathlib.Path("/x"))
                                       for k in ("n", "n1")}}
        counts, reasons = tmq.eligibility(ci, volatile_wal=False)
        self.assertFalse(counts)
        self.assertEqual(sum("iteration run" in r for r in reasons), 2, reasons)
        argv = ["--bin-dir-n", "/a", "--bin-dir-n1", "/b"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("RK_RC_MANIFEST")}
        with mock.patch.dict(os.environ, env, clear=True):
            a = tmq.parse_args(argv)
            self.assertEqual((a.rc_n, a.rc_n1), (None, None))
        with mock.patch.dict(os.environ, {"RK_RC_MANIFEST": "/m1.json",
                                          "RK_RC_MANIFEST_N": "/m0.json"}):
            a = tmq.parse_args(argv)
            self.assertEqual((a.rc_n, a.rc_n1), (pathlib.Path("/m0.json"), pathlib.Path("/m1.json")))

    def test_rc_binding_verifies_the_binary_the_voters_run(self) -> None:
        rc = tmq._rc_module()
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            bins = d / "bin"
            bins.mkdir()
            exe = bins / "rustkube"
            exe.write_bytes(b"#!/bin/sh\necho rk\n")
            exe.chmod(0o755)
            (bins / tmq.BIN_NAME).symlink_to("rustkube")
            sha, size = rc.sha256_file(exe)
            man = {"schema": rc.SCHEMA_VERSION, "rc_id": "rc9", "commit": "c" * 40,
                   "branch": "t3/wave5-batch", "builder": "pre-built", "profile": "release",
                   "cargo_profile": {"lto": "fat", "codegen_units": 1},
                   "binaries": {"rustkube": {"sha256": sha, "size_bytes": size,
                                             "package": "rustkube", "bin": "rustkube"}},
                   "results_file": "results.jsonl", "multicall_aliases": [tmq.BIN_NAME]}
            path = d / "manifest.json"
            path.write_text(json.dumps(man))
            got = tmq.rc_binding(path, bins)
            self.assertEqual((got["verified"], got["rc_id"], got["profile"]),
                             (True, "rc9", "release"))
            self.assertEqual(tmq.eligibility({**self.passing(), "rc": {"n": got, "n1": got}},
                                             volatile_wal=False), (True, []))
            exe.write_bytes(b"#!/bin/sh\necho gate build\n")
            with self.assertRaisesRegex(tmq.GateError, "does not verify"):
                tmq.rc_binding(path, bins)
            exe.write_bytes(b"#!/bin/sh\necho rk\n")
            path.write_text(json.dumps({**man, "multicall_aliases": ["rustkube-rt"]}))
            with self.assertRaisesRegex(tmq.GateError, "does not pin"):
                tmq.rc_binding(path, bins)
            path.write_text(json.dumps({**man, "profile": "gate"}))
            with self.assertRaisesRegex(tmq.GateError, "release"):
                tmq.rc_binding(path, bins)

    def test_last_safe_rollback_point(self) -> None:
        refused = {"refused": [1, 3], "served_all_acked": False}
        self.assertIn("before the first > 1 MiB write", tmq.last_safe_rollback_point(True, refused))
        self.assertIn("none established", tmq.last_safe_rollback_point(False, refused))
        self.assertIn("any point",
                      tmq.last_safe_rollback_point(True, {"refused": [], "served_all_acked": True}))
        self.assertIn("inconclusive", tmq.last_safe_rollback_point(True, {"refused": []}))

    def test_segment_versions_reads_golden_v2_and_a_v3_header(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            store = pathlib.Path(d)
            shutil.copytree(FIXTURE / "wal", store / "wal")
            self.assertEqual(set(tmq.segment_versions(store).values()), {fi.WAL_FORMAT_VERSION})
            seg = sorted((store / "wal").iterdir())[0]
            fi.rewrite_segment_header(seg, version=fi.WAL_FORMAT_VERSION_LARGE)
            self.assertIn(fi.WAL_FORMAT_VERSION_LARGE, tmq.segment_versions(store).values())
            self.assertEqual(tmq.segment_versions(store / "missing"), {})

    def test_mixed_quorum_report_lifts_only_the_single_node_reason(self) -> None:
        base = tur.parse_args(["--bin-dir-n", "/r"])
        counts, reasons = tur.gate_eligibility(base, crd_served=True, binaries=self.BINS)
        self.assertFalse(counts)
        self.assertTrue(any("single-node-only" in r for r in reasons))
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / "mq.json"
            args = tur.parse_args(["--bin-dir-n", "/r", "--mixed-quorum-report", str(path)])
            path.write_text(json.dumps({**self.passing(), "counts_for_gate": True}))
            self.assertEqual(tur.gate_eligibility(args, crd_served=True, binaries=self.BINS),
                             (True, []))
            other = {"n": self.BINS["n"], "n1": {"sha256": "c" * 64}}
            counts, reasons = tur.gate_eligibility(args, crd_served=True, binaries=other)
            self.assertFalse(counts)
            self.assertTrue(any("does not match" in r for r in reasons), reasons)
            for bad in ({"counts_for_gate": False}, {"result": "FAIL"}, {"scope": "x"}):
                path.write_text(json.dumps({**self.passing(), "counts_for_gate": True, **bad}))
                counts, reasons = tur.gate_eligibility(args, crd_served=True, binaries=self.BINS)
                self.assertFalse(counts, bad)
                self.assertTrue(any("mixed-quorum-report rejected" in r for r in reasons))
            path.write_text("{not json")
            self.assertFalse(tur.gate_eligibility(args, crd_served=True, binaries=self.BINS)[0])
            args = tur.parse_args(["--bin-dir-n", "/r", "--mixed-quorum-report", str(path),
                                   "--skip-negative"])
            path.write_text(json.dumps({**self.passing(), "counts_for_gate": True}))
            counts, reasons = tur.gate_eligibility(args, crd_served=True, binaries=self.BINS)
            self.assertEqual((counts, len(reasons)), (False, 1))


class LegacyVoterIdTest(unittest.TestCase):
    """F-150: the mixed-quorum harness records a pre-rc3 store's identity once before N+1."""

    def test_argv_only_for_a_store_without_an_identity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td) / "node-2"
            self.assertIsNone(tmq.legacy_voter_id_argv(pathlib.Path("/bin/true"), d, 2))
            (d / "ha" / "wal").mkdir(parents=True)
            argv = tmq.legacy_voter_id_argv(pathlib.Path("/bin/true"), d, 2)
            self.assertEqual(argv, [os.path.realpath("/bin/true"), "ctl", "snapshot", "voter-id",
                                    str(d), "--voter-id", "2", "--cluster-token", "rustkube-ha"])
            (d / "ha" / "rk-voter-id").write_bytes(b"x")
            self.assertIsNone(tmq.legacy_voter_id_argv(pathlib.Path("/bin/true"), d, 2))

    def test_support_is_detected_from_help(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for name, text, want in (("new", "  voter-id <DATA_DIR> --voter-id N", True),
                                     ("old", "  save <FILE> --data-dir DIR", False)):
                b = pathlib.Path(td) / name
                b.write_text(f"#!/bin/sh\necho '{text}'\n")
                b.chmod(0o755)
                self.assertIs(tmq.supports_voter_id(b), want, name)

class NReadsV3Test(unittest.TestCase):
    """F-149: a v3-capable N (rc2) is a supported N; the mode is explicit and documented."""

    def test_flag_parses_and_defaults_off(self) -> None:
        base = ["--bin-dir-n", "/n", "--bin-dir-n1", "/n1"]
        self.assertFalse(tmq.parse_args(base).n_reads_v3)
        self.assertTrue(tmq.parse_args(base + ["--n-reads-v3"]).n_reads_v3)

    def test_pre_v3_rolling_upgrade_is_documented_unsupported(self) -> None:
        # The module docstring, read from source: `PYTHONOPTIMIZE=2` strips `__doc__`
        # (and `ast.parse` under -OO drops it too).
        src = pathlib.Path(tmq.__file__).read_text(encoding="utf-8")
        m = re.match(r'(?:#[^\n]*\n|\s)*"""(.*?)"""', src, re.DOTALL)
        doc = m.group(1) if m else ""
        self.assertIn("--n-reads-v3", doc)
        self.assertIn("upgraded offline", doc)

if __name__ == "__main__":
    unittest.main()
