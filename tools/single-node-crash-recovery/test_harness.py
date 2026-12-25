#!/usr/bin/env python3
"""Unit tests for tools/single-node-crash-recovery (pure stdlib, offline)."""

from __future__ import annotations

import base64
import errno
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HARNESS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR))

import harness  # noqa: E402
import node_agent  # noqa: E402


class TestProcStatParsing(unittest.TestCase):
    def test_parses_standard_stat(self) -> None:
        fields_3_to_21 = " ".join(["S"] + ["0"] * 18)
        line = f"4242 (busybox) {fields_3_to_21} 987654 12345 678\n"
        self.assertEqual(node_agent.parse_proc_stat_starttime(line), 987654)

    def test_handles_spaces_and_parens_in_comm(self) -> None:
        fields_3_to_21 = " ".join(["R"] + ["1"] * 18)
        line = f"99 (weird (comm) name) {fields_3_to_21} 555111 999\n"
        self.assertEqual(node_agent.parse_proc_stat_starttime(line), 555111)

    def test_rejects_malformed_stat(self) -> None:
        with self.assertRaises(ValueError):
            node_agent.parse_proc_stat_starttime("no parens here")
        with self.assertRaises(ValueError):
            node_agent.parse_proc_stat_starttime("1 (x) S 0 0")


class TestCgroupBinding(unittest.TestCase):
    def test_exact_pod_and_container_cgroup_match(self) -> None:
        cg = "0::/user.slice/user-1000.slice/rustkube/pod-uid-abc/ctr-web-0\n"
        self.assertTrue(node_agent.cgroup_matches_container(cg, "uid-abc", "rustkube://web-0"))
        self.assertTrue(node_agent.cgroup_matches_container(cg, "uid-abc", "web-0"))

    def test_rejects_wrong_uid_id_or_prefix_spoof(self) -> None:
        cg = "0::/user.slice/rustkube/pod-uid-abc/ctr-web-0\n"
        self.assertFalse(node_agent.cgroup_matches_container(cg, "uid-ab", "rustkube://web-0"))
        self.assertFalse(node_agent.cgroup_matches_container(cg, "uid-abc", "rustkube://web"))
        self.assertFalse(node_agent.cgroup_matches_container(cg, "uid-other", "rustkube://web-0"))
        self.assertFalse(node_agent.cgroup_matches_container(cg, "", "rustkube://web-0"))
        self.assertFalse(node_agent.cgroup_matches_container(cg, "uid-abc", "rustkube://"))
        # Missing ctr- prefix must NOT match.
        legacy_cg = "0::/user.slice/rustkube/pod-uid-abc/web-0\n"
        self.assertFalse(node_agent.cgroup_matches_container(legacy_cg, "uid-abc", "rustkube://web-0"))

    def test_find_container_pids_for_pod_filters_strictly_by_cgroup(self) -> None:
        fields_3_to_21 = " ".join(["S"] + ["0"] * 18)
        with tempfile.TemporaryDirectory() as td:
            proc_root = pathlib.Path(td)
            # Process 101: busybox httpd in DIFFERENT pod/container cgroup.
            p101 = proc_root / "101"
            p101.mkdir()
            (p101 / "cgroup").write_text("0::/rustkube/pod-other-uid/ctr-other-ctr\n")
            (p101 / "cmdline").write_bytes(b"/bin/busybox\x00httpd\x00-f\x00")
            (p101 / "stat").write_text(f"101 (busybox) {fields_3_to_21} 1111 0\n")

            # Process 202: busybox httpd in EXACT matching pod/container cgroup.
            p202 = proc_root / "202"
            p202.mkdir()
            (p202 / "cgroup").write_text("0::/rustkube/pod-target-uid/ctr-target-ctr\n")
            (p202 / "cmdline").write_bytes(b"/bin/busybox\x00httpd\x00-f\x00-vv\x00")
            (p202 / "stat").write_text(f"202 (busybox) {fields_3_to_21} 2222 0\n")

            found = node_agent.find_container_pids_for_pod(
                "target-uid", "rustkube://target-ctr", proc_root=proc_root
            )
            self.assertEqual(found, [(202, 2222)])


class TestKubeletProbeLogs(unittest.TestCase):
    def test_parses_rfc3339_nano_and_counts_probes(self) -> None:
        ts = node_agent.parse_cri_rfc3339_ns("2026-12-05T07:05:18.123456789Z")
        self.assertIsNotNone(ts)
        self.assertEqual(ts % 1_000_000_000, 123456789)
        self.assertIsNone(node_agent.parse_cri_rfc3339_ns("not-a-timestamp"))

        with tempfile.TemporaryDirectory() as td:
            ldir = pathlib.Path(td)
            (ldir / "0.log").write_text(
                "2026-12-05T07:05:18.100000000Z stderr F 10.244.0.1:40001: GET /\n"
                "2026-12-05T07:05:19.200000000Z stderr F 10.244.0.1:40002: GET /kubelet-probe\n"
                "2026-12-05T07:05:20.300000000Z stderr F 10.244.0.1:40003: GET /kubelet-probe\n"
            )
            count, latest_ns = node_agent.inspect_kubelet_probes(ldir)
            self.assertEqual(count, 2)
            self.assertEqual(latest_ns, node_agent.parse_cri_rfc3339_ns("2026-12-05T07:05:20.300000000Z"))


class TestKubeconfigExtraction(unittest.TestCase):
    def test_extracts_server_and_tls_files(self) -> None:
        ca_b = b"CA-CERT-BYTES"
        cert_b = b"CLIENT-CERT-BYTES"
        key_b = b"CLIENT-KEY-BYTES"
        kc_text = (
            "apiVersion: v1\n"
            "kind: Config\n"
            "clusters:\n"
            "- cluster:\n"
            "    server: \"https://127.0.0.1:6443\"\n"
            f"    certificate-authority-data: \"{base64.b64encode(ca_b).decode()}\"\n"
            "users:\n"
            "- user:\n"
            f"    client-certificate-data: {base64.b64encode(cert_b).decode()}\n"
            f"    client-key-data: '{base64.b64encode(key_b).decode()}'\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            kc = root / "admin.kubeconfig"
            kc.write_text(kc_text)
            tls_dir = root / "tls"
            url, ca, cert, key = node_agent.extract_kubeconfig_tls(kc, tls_dir)
            self.assertEqual(url, "https://127.0.0.1:6443")
            self.assertEqual(ca.read_bytes(), ca_b)
            self.assertEqual(cert.read_bytes(), cert_b)
            self.assertEqual(key.read_bytes(), key_b)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)


class TestOciImageBuilder(unittest.TestCase):
    def test_builds_deterministic_image(self) -> None:
        fake_elf = b"\x7fELF" + b"\x00" * 64
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bb = root / "busybox"
            bb.write_bytes(fake_elf)
            out1 = root / "img1"
            out2 = root / "img2"
            idx1 = node_agent.build_oci_image(bb, out1, marker="test-ok")
            idx2 = node_agent.build_oci_image(bb, out2, marker="test-ok")
            self.assertEqual(idx1, idx2)
            self.assertTrue(idx1["manifest"].startswith("sha256:"))
            manifest_hex = idx1["manifest"].split(":", 1)[1]
            manifest = json.loads((out1 / "blobs" / manifest_hex).read_text())
            self.assertEqual(manifest["schemaVersion"], 2)
            self.assertEqual(len(manifest["layers"]), 1)

    def test_rejects_non_elf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            bad = root / "not-elf"
            bad.write_bytes(b"#!/bin/sh\n")
            with self.assertRaises(RuntimeError):
                node_agent.build_oci_image(bad, root / "img")


class TestProtocolResponseParsing(unittest.TestCase):
    def test_valid_201_succeeds(self) -> None:
        raw = json.dumps({"metadata": {"name": "cm-1", "resourceVersion": "42"}}).encode("utf-8")
        obj, rv = node_agent.parse_acked_write_response(201, raw, "POST cm-1")
        self.assertEqual(rv, 42)
        self.assertEqual(obj["metadata"]["name"], "cm-1")

    def test_rejects_malformed_200_201_responses(self) -> None:
        bad_bodies = [
            b"",
            b"{not-valid-json",
            b"[]",
            b"{}",
            b'{"metadata": {}}',
            b'{"metadata": {"resourceVersion": ""}}',
            b'{"metadata": {"resourceVersion": "abc"}}',
            b'{"metadata": {"resourceVersion": "0"}}',
            b'{"metadata": {"resourceVersion": "-5"}}',
            b'{"metadata": {"resourceVersion": true}}',
        ]
        for body in bad_bodies:
            with self.assertRaises(node_agent.ProtocolViolationError):
                node_agent.parse_acked_write_response(201, body, "POST test")

    def test_rejects_huge_5000_digit_and_non_u64_rv(self) -> None:
        max_u64 = (1 << 64) - 1
        ok_body = json.dumps({"metadata": {"resourceVersion": str(max_u64)}}).encode("utf-8")
        _, parsed_max = node_agent.parse_acked_write_response(201, ok_body, "POST max-u64")
        self.assertEqual(parsed_max, max_u64)

        huge_str_body = json.dumps({"metadata": {"resourceVersion": "9" * 5000}}).encode("utf-8")
        huge_int_body = (b'{"metadata": {"resourceVersion": ' + b"9" * 5000 + b"}}")
        over_u64_body = json.dumps({"metadata": {"resourceVersion": str(max_u64 + 1)}}).encode("utf-8")
        twenty_one_digits = json.dumps({"metadata": {"resourceVersion": "1" + "0" * 20}}).encode("utf-8")
        for body in (huge_str_body, huge_int_body, over_u64_body, twenty_one_digits):
            with self.assertRaises(node_agent.ProtocolViolationError):
                node_agent.parse_acked_write_response(201, body, "POST huge-rv")


class TestLedgerVerification(unittest.TestCase):
    def _make_item(self, name: str, data: dict[str, str], rv: int) -> dict:
        return {
            "metadata": {"name": name, "resourceVersion": str(rv)},
            "data": dict(data),
        }

    def test_exact_match_passes(self) -> None:
        d1 = node_agent.make_cm_data("k", 1, 0)
        d2 = node_agent.make_cm_data("k", 1, 1)
        acked = {
            "cm-1": {"data": d1, "rv": 10},
            "cm-2": {"data": d2, "rv": 12},
        }
        obs = {
            "cm-1": self._make_item("cm-1", d1, 10),
            "cm-2": self._make_item("cm-2", d2, 12),
        }
        self.assertEqual(node_agent.verify_ledger_against_items(acked, obs, 15, 12, min_list_rv=15), [])

    def test_detects_lost_write(self) -> None:
        d1 = node_agent.make_cm_data("k", 1, 0)
        acked = {"cm-1": {"data": d1, "rv": 10}}
        errs = node_agent.verify_ledger_against_items(acked, {}, 12, 10)
        self.assertEqual(len(errs), 1)
        self.assertIn("LOST_WRITE", errs[0])

    def test_detects_full_data_field_corruption(self) -> None:
        d1 = node_agent.make_cm_data("k", 1, 0)
        acked = {"cm-1": {"data": d1, "rv": 10}}
        # Mutate ONLY `seq` while keeping payload + sha256 identical -> MUST fail!
        bad_data = dict(d1, seq="999")
        obs = {"cm-1": self._make_item("cm-1", bad_data, 10)}
        errs = node_agent.verify_ledger_against_items(acked, obs, 12, 10)
        self.assertTrue(any("CORRUPT_WRITE" in e for e in errs))

        # Extra unexpected field in data -> MUST fail!
        extra_data = dict(d1, extra="oops")
        obs2 = {"cm-1": self._make_item("cm-1", extra_data, 10)}
        errs2 = node_agent.verify_ledger_against_items(acked, obs2, 12, 10)
        self.assertTrue(any("CORRUPT_WRITE" in e for e in errs2))

    def test_detects_list_rv_regression_across_crashes(self) -> None:
        d1 = node_agent.make_cm_data("k", 1, 0)
        acked = {"cm-1": {"data": d1, "rv": 20}}
        obs = {"cm-1": self._make_item("cm-1", d1, 20)}
        # Regression below max_acked_rv
        errs = node_agent.verify_ledger_against_items(acked, obs, 19, 20)
        self.assertTrue(any("RV_REGRESSION" in e for e in errs))
        # Regression below earlier observed list_rv (even if >= max_acked_rv!)
        errs2 = node_agent.verify_ledger_against_items(acked, obs, 25, 20, min_list_rv=30)
        self.assertTrue(any("RV_REGRESSION" in e for e in errs2))

    def test_uncertain_post_valid_or_absent_ok_torn_fails(self) -> None:
        d1 = node_agent.make_cm_data("k", 1, 0)
        unc = {"cm-u": {"op": "POST", "old_data": None, "new_data": d1, "old_rv": 0, "cycle": 1}}
        self.assertEqual(node_agent.verify_ledger_against_items({}, {}, 5, 0, uncertain=unc), [])
        obs_ok = {"cm-u": self._make_item("cm-u", d1, 6)}
        self.assertEqual(node_agent.verify_ledger_against_items({}, obs_ok, 6, 0, uncertain=unc), [])
        obs_bad = {"cm-u": self._make_item("cm-u", dict(d1, cycle="999"), 6)}
        errs = node_agent.verify_ledger_against_items({}, obs_bad, 6, 0, uncertain=unc)
        self.assertTrue(any("TORN_WRITE" in e for e in errs))

    def test_uncertain_put_exact_old_or_new_only_and_never_missing(self) -> None:
        old_d = node_agent.make_cm_data("rolling", 1, 1)
        new_d = node_agent.make_cm_data("rolling", 1, 2)
        acked = {"cm-r": {"data": old_d, "rv": 10}}
        unc = {"cm-r": {"op": "PUT", "old_data": old_d, "new_data": new_d, "old_rv": 10, "cycle": 1}}

        # Exact old_data passes.
        obs_old = {"cm-r": self._make_item("cm-r", old_d, 10)}
        self.assertEqual(node_agent.verify_ledger_against_items(acked, obs_old, 12, 10, uncertain=unc), [])

        # Exact new_data with strictly higher RV passes.
        obs_new = {"cm-r": self._make_item("cm-r", new_d, 11)}
        self.assertEqual(node_agent.verify_ledger_against_items(acked, obs_new, 12, 10, uncertain=unc), [])

        # Missing existing key MUST fail!
        errs_missing = node_agent.verify_ledger_against_items(acked, {}, 12, 10, uncertain=unc)
        self.assertTrue(any("LOST_WRITE" in e for e in errs_missing))

        # Torn/mixed fields (new payload + old seq) MUST fail!
        mixed = dict(new_d, seq=old_d["seq"])
        obs_mixed = {"cm-r": self._make_item("cm-r", mixed, 11)}
        errs_mixed = node_agent.verify_ledger_against_items(acked, obs_mixed, 12, 10, uncertain=unc)
        self.assertTrue(any("TORN_WRITE" in e for e in errs_mixed))

        # Committed new_data with non-advancing RV MUST fail!
        obs_same_rv = {"cm-r": self._make_item("cm-r", new_d, 10)}
        errs_rv = node_agent.verify_ledger_against_items(acked, obs_same_rv, 12, 10, uncertain=unc)
        self.assertTrue(any("RV_NON_MONOTONIC" in e for e in errs_rv))

        # Reconciliation folds committed PUT into acked and clears uncertain.
        new_max, stats = node_agent.reconcile_uncertain_into_acked(acked, dict(unc), obs_new, 10)
        self.assertEqual(new_max, 11)
        self.assertEqual(stats["committed_puts"], 1)
        self.assertEqual(acked["cm-r"]["data"], new_d)
        self.assertEqual(acked["cm-r"]["rv"], 11)


class TestPodReadoptionVerification(unittest.TestCase):
    def setUp(self) -> None:
        self.baseline = {
            "pod_uid": "uid-1234",
            "pod_ip": "10.244.0.2",
            "container_id": "rustkube://ctr-abc",
            "started_at": "2026-01-01T00:00:00Z",
            "pid": 42,
            "starttime": 9001,
        }
        self.pod = {
            "metadata": {"uid": "uid-1234"},
            "status": {
                "phase": "Running",
                "podIP": "10.244.0.2",
                "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [
                    {
                        "ready": True,
                        "containerID": "rustkube://ctr-abc",
                        "restartCount": 0,
                        "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}},
                    }
                ],
            },
        }

    def test_identical_pod_with_fresh_kubelet_probe_passes(self) -> None:
        errs = node_agent.verify_pod_readoption(
            self.baseline,
            self.pod,
            [(42, 9001)],
            node_agent.POD_MARKER,
            probes_before=5,
            probes_after=6,
            latest_probe_ns=2000,
            min_probe_ns=1500,
        )
        self.assertEqual(errs, [])

    def test_detects_missing_pod_ready_condition(self) -> None:
        self.pod["status"]["conditions"] = [{"type": "Ready", "status": "False"}]
        errs = node_agent.verify_pod_readoption(self.baseline, self.pod, [(42, 9001)], node_agent.POD_MARKER)
        self.assertTrue(any("POD_CONDITION_NOT_READY" in e for e in errs))

    def test_detects_no_fresh_kubelet_probe_after_restart(self) -> None:
        errs = node_agent.verify_pod_readoption(
            self.baseline,
            self.pod,
            [(42, 9001)],
            node_agent.POD_MARKER,
            probes_before=5,
            probes_after=5,
            latest_probe_ns=2000,
            min_probe_ns=1500,
        )
        self.assertTrue(any("KUBELET_READOPTION_NO_FRESH_PROBE" in e for e in errs))

    def test_detects_stale_kubelet_probe_timestamp(self) -> None:
        errs = node_agent.verify_pod_readoption(
            self.baseline,
            self.pod,
            [(42, 9001)],
            node_agent.POD_MARKER,
            probes_before=5,
            probes_after=6,
            latest_probe_ns=1000,
            min_probe_ns=1500,
        )
        self.assertTrue(any("KUBELET_READOPTION_STALE_PROBE_TS" in e for e in errs))

    def test_detects_pid_starttime_restart_cid_and_http_failures(self) -> None:
        self.assertTrue(
            any("CONTAINER_PID_CHANGED" in e for e in node_agent.verify_pod_readoption(
                self.baseline, self.pod, [(43, 9001)], node_agent.POD_MARKER
            ))
        )
        self.assertTrue(
            any("CONTAINER_STARTTIME_CHANGED" in e for e in node_agent.verify_pod_readoption(
                self.baseline, self.pod, [(42, 9999)], node_agent.POD_MARKER
            ))
        )
        self.pod["status"]["containerStatuses"][0]["restartCount"] = 1
        self.assertTrue(
            any("CONTAINER_RESTARTED" in e for e in node_agent.verify_pod_readoption(
                self.baseline, self.pod, [(42, 9001)], node_agent.POD_MARKER
            ))
        )
        self.pod["status"]["containerStatuses"][0]["restartCount"] = 0
        self.pod["status"]["containerStatuses"][0]["containerID"] = "rustkube://ctr-new"
        self.assertTrue(
            any("CONTAINER_ID_CHANGED" in e for e in node_agent.verify_pod_readoption(
                self.baseline, self.pod, [(42, 9001)], node_agent.POD_MARKER
            ))
        )
        self.pod["status"]["containerStatuses"][0]["containerID"] = "rustkube://ctr-abc"
        self.assertTrue(
            any("POD_HTTP_FAILED" in e for e in node_agent.verify_pod_readoption(
                self.baseline, self.pod, [(42, 9001)], None
            ))
        )


class TestWalBinaryInspection(unittest.TestCase):
    def test_parses_valid_rkws_and_rkwf_frames(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wal_dir = pathlib.Path(td)
            seg_len = 4 * node_agent.WAL_BLOCK_SIZE
            buf = bytearray(seg_len)
            # Block 0: RKWS v2 segment header (epoch=3, slot=0, base_seq=1, base_index=1)
            seg_hdr = node_agent.WAL_SEG_HDR_STRUCT.pack(
                node_agent.WAL_SEG_MAGIC, 2, 0, 52, 3, 0, 0, 1, 1, seg_len, 0x12345678
            )
            buf[0 : len(seg_hdr)] = seg_hdr
            # Block 1: RKWF v2 frame (epoch=3, seq=1, first_index=1, payload_len=128, records=2, frame_len=4096)
            f1 = node_agent.WAL_FRAME_HDR_STRUCT.pack(
                node_agent.WAL_FRAME_MAGIC, 2, 0, 48, 3, 1, 1, 128, 2, node_agent.WAL_BLOCK_SIZE, 0xAABBCCDD
            )
            buf[node_agent.WAL_BLOCK_SIZE : node_agent.WAL_BLOCK_SIZE + len(f1)] = f1
            # Block 2: RKWF v2 frame (epoch=3, seq=2, first_index=3, payload_len=256, records=3, frame_len=4096)
            f2 = node_agent.WAL_FRAME_HDR_STRUCT.pack(
                node_agent.WAL_FRAME_MAGIC, 2, 0, 48, 3, 2, 3, 256, 3, node_agent.WAL_BLOCK_SIZE, 0x11223344
            )
            buf[2 * node_agent.WAL_BLOCK_SIZE : 2 * node_agent.WAL_BLOCK_SIZE + len(f2)] = f2
            (wal_dir / "seg-000.wal").write_bytes(buf)

            with mock.patch.object(
                node_agent,
                "verify_wal_nocow",
                return_value={"fs_type": "ext4", "nocow_checked": False, "nocow_ok": False, "segments": []},
            ):
                info = node_agent.inspect_wal_state(wal_dir, require_nonempty=True)
            self.assertEqual(info["valid_segments"], 1)
            self.assertEqual(info["valid_frames"], 2)
            self.assertEqual(info["total_records"], 5)
            self.assertEqual(info["total_payload_bytes"], 384)
            self.assertEqual(info["max_epoch"], 3)
            self.assertEqual(info["max_seq"], 2)
            self.assertEqual(info["max_index"], 5)

    def test_rejects_empty_wal_when_nonempty_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wal_dir = pathlib.Path(td)
            (wal_dir / "seg-000.wal").write_bytes(b"\x00" * (2 * node_agent.WAL_BLOCK_SIZE))
            with mock.patch.object(
                node_agent,
                "verify_wal_nocow",
                return_value={"fs_type": "ext4", "nocow_checked": False, "nocow_ok": False, "segments": []},
            ):
                with self.assertRaises(RuntimeError):
                    node_agent.inspect_wal_state(wal_dir, require_nonempty=True)


class TestHostLedgerDurability(unittest.TestCase):
    def test_intent_persisted_before_ack_and_promoted_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jpath = pathlib.Path(td) / "host-ledger.jsonl"
            ledger = harness.HostLedger(jpath)
            d1 = node_agent.make_cm_data("pc", 1, 0)
            d2 = node_agent.make_cm_data("pc", 1, 1)

            ledger.record_intent("cm-1", "POST", None, d1, 0, 1)
            replayed1 = harness.HostLedger.replay_journal(jpath)
            self.assertIn("cm-1", replayed1.uncertain)
            self.assertNotIn("cm-1", replayed1.acked)

            ledger.promote_acked("cm-1", d1, 55, 1)
            ledger.record_intent("cm-1", "PUT", d1, d2, 55, 1)
            replayed2 = harness.HostLedger.replay_journal(jpath)
            self.assertEqual(replayed2.acked["cm-1"]["data"], d1)
            self.assertEqual(replayed2.acked["cm-1"]["rv"], 55)
            self.assertEqual(replayed2.uncertain["cm-1"]["op"], "PUT")
            self.assertEqual(replayed2.uncertain["cm-1"]["old_data"], d1)
            self.assertEqual(replayed2.uncertain["cm-1"]["new_data"], d2)

    def test_replay_journal_matches_live_state_after_seed_writes_and_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jpath = pathlib.Path(td) / "host-ledger.jsonl"
            ledger = harness.HostLedger(jpath)

            d_seed_a = node_agent.make_cm_data("phase-a", 1, 0)
            d_seed_r0 = node_agent.make_cm_data("rolling-0", 1, 1)
            d_seed_r1 = node_agent.make_cm_data("rolling-1", 1, 2)
            ledger.seed_from_phase_a({
                "acked": {
                    "cm-seed-a": {"data": d_seed_a, "rv": 100, "cycle": 1},
                    "cm-rolling-0": {"data": d_seed_r0, "rv": 101, "cycle": 1},
                    "cm-rolling-1": {"data": d_seed_r1, "rv": 102, "cycle": 1},
                },
                "max_acked_rv": 102,
                "max_observed_list_rv": 105,
                "total_acked_ops": 12,
                "wal_max_index": 40,
            })

            # Normal acked POST
            d_post_acked = node_agent.make_cm_data("pc", 1, 10)
            ledger.record_intent("cm-p1-acked", "POST", None, d_post_acked, 0, 1)
            ledger.promote_acked("cm-p1-acked", d_post_acked, 110, 1)

            # Uncertain ops in flight at power cut:
            # 1) PUT committed, 2) PUT rolled back, 3) POST committed, 4) POST absent
            d_r0_new = node_agent.make_cm_data("rolling-0", 1, 11)
            d_r1_new = node_agent.make_cm_data("rolling-1", 1, 12)
            d_post_comm = node_agent.make_cm_data("pc", 1, 13)
            d_post_abs = node_agent.make_cm_data("pc", 1, 14)

            ledger.record_intent("cm-rolling-0", "PUT", d_seed_r0, d_r0_new, 101, 1)
            ledger.mark_disconnected("cm-rolling-0", "PUT")
            ledger.record_intent("cm-rolling-1", "PUT", d_seed_r1, d_r1_new, 102, 1)
            ledger.mark_disconnected("cm-rolling-1", "PUT")
            ledger.record_intent("cm-p1-comm", "POST", None, d_post_comm, 0, 1)
            ledger.mark_disconnected("cm-p1-comm", "POST")
            ledger.record_intent("cm-p1-abs", "POST", None, d_post_abs, 0, 1)
            ledger.mark_disconnected("cm-p1-abs", "POST")

            # Mid-flight replay before reconciliation must match live state identically.
            mid = harness.HostLedger.replay_journal(jpath)
            self.assertEqual(mid.acked, ledger.acked)
            self.assertEqual(mid.uncertain, ledger.uncertain)
            self.assertEqual(mid.max_acked_rv, ledger.max_acked_rv)
            self.assertEqual(mid.max_observed_list_rv, ledger.max_observed_list_rv)
            self.assertEqual(mid.total_acked_ops, ledger.total_acked_ops)
            self.assertEqual(mid.total_uncertain_ops, ledger.total_uncertain_ops)
            self.assertEqual(mid.total_uncertain_puts, ledger.total_uncertain_puts)
            self.assertEqual(mid.max_wal_index, ledger.max_wal_index)

            observed = {
                "cm-seed-a": {"metadata": {"name": "cm-seed-a", "resourceVersion": "100"}, "data": d_seed_a},
                "cm-p1-acked": {"metadata": {"name": "cm-p1-acked", "resourceVersion": "110"}, "data": d_post_acked},
                "cm-rolling-0": {"metadata": {"name": "cm-rolling-0", "resourceVersion": "111"}, "data": d_r0_new},
                "cm-rolling-1": {"metadata": {"name": "cm-rolling-1", "resourceVersion": "102"}, "data": d_seed_r1},
                "cm-p1-comm": {"metadata": {"name": "cm-p1-comm", "resourceVersion": "112"}, "data": d_post_comm},
            }
            stats = ledger.reconcile_after_verify(observed, list_rv=120)
            ledger.record_wal_index(77)
            self.assertEqual(stats, {"promoted_posts": 1, "absent_posts": 1, "committed_puts": 1, "rolled_back_puts": 1})

            replayed = harness.HostLedger.replay_journal(jpath)
            self.assertEqual(replayed.acked, ledger.acked)
            self.assertEqual(replayed.uncertain, {})
            self.assertEqual(replayed.uncertain, ledger.uncertain)
            self.assertEqual(replayed.max_acked_rv, ledger.max_acked_rv)
            self.assertEqual(replayed.max_observed_list_rv, ledger.max_observed_list_rv)
            self.assertEqual(replayed.total_acked_ops, ledger.total_acked_ops)
            self.assertEqual(replayed.total_uncertain_ops, ledger.total_uncertain_ops)
            self.assertEqual(replayed.total_uncertain_puts, ledger.total_uncertain_puts)
            self.assertEqual(replayed.max_wal_index, ledger.max_wal_index)


class TestHostSafetyAndCrashProtocol(unittest.TestCase):
    def test_default_cli_has_no_private_hosts(self) -> None:
        ap = harness.build_parser()
        args = ap.parse_args([])
        self.assertEqual(args.ssh_host, "")
        self.assertEqual(args.lima_instance, "")
        self.assertEqual(args.kill_cycles, 100)
        self.assertEqual(args.powercut_cycles, 10)
        self.assertEqual(args.work_dir, "/var/tmp/rk-crash-recovery")

    def test_ssh_option_injection_guard_and_double_dash(self) -> None:
        for bad in ("-oProxyCommand=id", "-Jjump", "", "host with space", "host\nnewline"):
            with self.assertRaises(RuntimeError):
                harness.validate_ssh_host(bad)
        runner = harness.RemoteRunner("valid-host", "valid-vm", "limactl")
        base = runner.ssh_base(local_forward=(12345, 6443))
        self.assertEqual(base[-2:], ["--", "valid-host"])
        self.assertIn("-L", base)
        self.assertIn("127.0.0.1:12345:127.0.0.1:6443", base)

    def test_validate_run_dir_under_base(self) -> None:
        ok = harness.validate_run_dir_under_base("/var/tmp/base/rk-crash-run-abc123", "/var/tmp/base")
        self.assertEqual(ok, "/var/tmp/base/rk-crash-run-abc123")
        for bad in (
            "/var/tmp/base",
            "/",
            "/var/tmp/other/rk-crash-run-abc123",
            "/var/tmp/base/rk-crash-run-abc123/sub",
            "/var/tmp/base/rk-crash-run-../oops",
        ):
            with self.assertRaises(RuntimeError):
                harness.validate_run_dir_under_base(bad, "/var/tmp/base")

    def test_validate_cli_requires_at_least_one_active_phase(self) -> None:
        ap = harness.build_parser()
        with self.assertRaises(RuntimeError):
            harness.validate_cli_args(ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "0"]))
        with self.assertRaises(RuntimeError):
            harness.validate_cli_args(ap.parse_args(["--kill-cycles", "-1", "--powercut-cycles", "1"]))
        with self.assertRaises(RuntimeError):
            harness.validate_cli_args(ap.parse_args(["--local-smoke", "--kill-cycles", "0"]))
        # Valid single-phase configs pass.
        harness.validate_cli_args(ap.parse_args(["--kill-cycles", "1", "--powercut-cycles", "0"]))
        harness.validate_cli_args(ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1"]))

    def test_boot_id_mismatch_refuses_powercut(self) -> None:
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        with mock.patch.object(runner, "read_remote_boot_id", return_value="aaaa-1111"), mock.patch.object(
            runner, "read_lima_boot_id", return_value="bbbb-2222"
        ):
            with self.assertRaises(RuntimeError) as ctx:
                harness.verify_lima_ssh_identity(runner)
            self.assertIn("REFUSING destructive power cut", str(ctx.exception))

        with mock.patch.object(runner, "read_remote_boot_id", return_value="aaaa-1111"), mock.patch.object(
            runner, "read_lima_boot_id", return_value="aaaa-1111"
        ):
            self.assertEqual(harness.verify_lima_ssh_identity(runner), "aaaa-1111")

    def test_premature_eof_before_powercut_is_fatal(self) -> None:
        class FakePopen:
            def __init__(self, stdout_text: str, rc: int = 1) -> None:
                self.stdin = io.StringIO()
                self.stdout = io.StringIO(stdout_text)
                self.stderr = io.StringIO("simulated worker crash\n")
                self.returncode = rc

            def poll(self) -> int:
                return self.returncode

            def wait(self, timeout: float | None = None) -> int:
                return self.returncode

            def terminate(self) -> None:
                pass

            def kill(self) -> None:
                pass

        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "2"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            with mock.patch.object(runner, "ssh_stream", return_value=FakePopen("", rc=1)):
                with self.assertRaises(RuntimeError) as ctx:
                    harness.run_powercut_cycle(
                        runner,
                        cycle=1,
                        remote_work="/var/tmp/base/rk-crash-run-test",
                        remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                        host_ledger=ledger,
                        host_tmp_dir=td_path,
                        expected_pod_uid="",
                        args=args,
                        verify_only=False,
                        prior_cycle_wrote=False,
                        active_procs=[],
                    )
                self.assertIn("prematurely", str(ctx.exception))

    def test_malformed_201_during_powercut_is_fatal_never_uncertain(self) -> None:
        ready_line = json.dumps({
            "event": "ready",
            "cycle": 1,
            "boot_id": "boot-aaa",
            "server_boot_ms": 100.0,
            "pod_uid": "uid-1",
            "pod_ip": "10.244.0.2",
            "pod_container_id": "rustkube://ctr-1",
            "pod_pid": 123,
            "pod_ready_condition": True,
            "wal_nocow": {"max_index": 10, "valid_frames": 2},
            "checkpoint_files": [],
        }) + "\n"

        class AlivePipe:
            def __init__(self, first_line: str) -> None:
                self._lines = [first_line]
                self._closed = False

            def __iter__(self):
                for line in self._lines:
                    yield line
                while not self._closed:
                    import time
                    time.sleep(0.02)

            def close(self) -> None:
                self._closed = True

        class AlivePopen:
            def __init__(self) -> None:
                self.stdin = io.StringIO()
                self.stdout = AlivePipe(ready_line)
                self.stderr = io.StringIO("")
                self.returncode: int | None = None

            def poll(self) -> int | None:
                return self.returncode

            def wait(self, timeout: float | None = None) -> int:
                self.returncode = 0
                self.stdout.close()
                return 0

            def terminate(self) -> None:
                self.returncode = -15
                self.stdout.close()

            def kill(self) -> None:
                self.returncode = -9
                self.stdout.close()

        class Malformed201Client:
            def list_configmaps(self) -> tuple[int, dict]:
                items = []
                for idx, rname in enumerate(node_agent.ROLLING_KEYS):
                    items.append({
                        "metadata": {"name": rname, "resourceVersion": str(10 + idx)},
                        "data": node_agent.make_cm_data(f"r{idx}", 0, 0),
                    })
                return 200, {"metadata": {"resourceVersion": "20"}, "items": items}

            def get_pod(self, pod_name: str = node_agent.POD_NAME) -> tuple[int, dict]:
                return 200, {
                    "metadata": {"uid": "uid-1"},
                    "status": {
                        "phase": "Running",
                        "conditions": [{"type": "Ready", "status": "True"}],
                        "containerStatuses": [{"ready": True}],
                    },
                }

            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                return 201, b'{"metadata":{}}'  # Malformed 201 missing resourceVersion!

            def put_configmap_raw(
                self, name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0
            ) -> tuple[int, bytes]:
                return 200, b"not-json"  # Malformed 200!

        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "2"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            with mock.patch.object(runner, "ssh_stream", return_value=AlivePopen()), mock.patch.object(
                runner, "read_lima_boot_id", return_value="boot-aaa"
            ), mock.patch.object(
                node_agent.K8sClient, "from_kubeconfig", return_value=Malformed201Client()
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    harness.run_powercut_cycle(
                        runner,
                        cycle=1,
                        remote_work="/var/tmp/base/rk-crash-run-test",
                        remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                        host_ledger=ledger,
                        host_tmp_dir=td_path,
                        expected_pod_uid="uid-1",
                        args=args,
                        verify_only=False,
                        prior_cycle_wrote=False,
                        active_procs=[],
                    )
                self.assertIn("fatal failure before power cut", str(ctx.exception))

    def test_parse_last_json_line(self) -> None:
        out = "noise line\n{\"ok\": true, \"n\": 100}\n"
        self.assertEqual(harness.parse_last_json_line(out), {"ok": True, "n": 100})


class _ControllablePipe:
    """Thread-safe line pipe allowing tests to push events or trigger EOF on demand."""

    def __init__(self, initial_lines: list[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._lines: list[str] = list(initial_lines or [])
        self._closed = False

    def push(self, line: str) -> None:
        with self._cond:
            self._lines.append(line)
            self._cond.notify_all()

    def close(self) -> None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()

    def __iter__(self):
        while True:
            with self._cond:
                while not self._lines and not self._closed:
                    self._cond.wait(timeout=0.05)
                if self._lines:
                    line = self._lines.pop(0)
                elif self._closed:
                    return
                else:
                    continue
            yield line


class _ControllablePopen:
    def __init__(self, ready_line: str) -> None:
        self.stdin = io.StringIO()
        self.stdout = _ControllablePipe([ready_line])
        self.stderr = io.StringIO("")
        self.returncode: int | None = None

    def finish(self, rc: int) -> None:
        self.returncode = rc
        self.stdout.close()

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            self.returncode = 0
            self.stdout.close()
        return self.returncode

    def terminate(self) -> None:
        if self.returncode is None:
            self.returncode = -15
        self.stdout.close()

    def kill(self) -> None:
        if self.returncode is None:
            self.returncode = -9
        self.stdout.close()


class _StubbornPopen(_ControllablePopen):
    """Fake Popen whose wait(timeout=...) blocks and raises TimeoutExpired while still alive."""

    def __init__(self, ready_line: str) -> None:
        super().__init__(ready_line)
        self._done = threading.Event()
        self.terminate_called = False

    def finish(self, rc: int) -> None:
        super().finish(rc)
        self._done.set()

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is not None:
            return self.returncode
        if not self._done.wait(timeout=timeout):
            raise subprocess.TimeoutExpired(cmd=["ssh"], timeout=timeout or 0.0)
        if self.returncode is None:
            raise RuntimeError("fake process signaled done without returncode")
        return self.returncode

    def terminate(self) -> None:
        self.terminate_called = True
        super().terminate()
        self._done.set()

    def kill(self) -> None:
        super().kill()
        self._done.set()


def _make_ready_line(boot_id: str = "boot-aaa") -> str:
    return (
        json.dumps({
            "event": "ready",
            "cycle": 1,
            "boot_id": boot_id,
            "server_boot_ms": 50.0,
            "pod_uid": "uid-1",
            "pod_ip": "10.244.0.2",
            "pod_container_id": "rustkube://ctr-1",
            "pod_pid": 123,
            "pod_ready_condition": True,
            "wal_nocow": {"max_index": 10, "valid_frames": 2},
            "checkpoint_files": [],
        })
        + "\n"
    )


class _BaseFakeClient:
    """Configurable fake K8sClient for deterministic Phase A and Phase B tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rv = 20
        self.kill_ev = threading.Event()

    def _next_rv(self) -> int:
        with self._lock:
            self._rv += 1
            return self._rv

    def list_configmaps(self) -> tuple[int, dict]:
        items = []
        for idx, rname in enumerate(node_agent.ROLLING_KEYS):
            items.append({
                "metadata": {"name": rname, "resourceVersion": str(10 + idx)},
                "data": node_agent.make_cm_data(f"r{idx}", 0, 0),
            })
        return 200, {"metadata": {"resourceVersion": "20"}, "items": items}

    def get_pod(self, pod_name: str = node_agent.POD_NAME) -> tuple[int, dict]:
        return 200, {
            "metadata": {"uid": "uid-1"},
            "status": {
                "phase": "Running",
                "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [{"ready": True}],
            },
        }

    def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
        if self.kill_ev.is_set():
            raise ConnectionResetError("killed")
        rv = self._next_rv()
        return 201, json.dumps({"metadata": {"name": name, "resourceVersion": str(rv)}}).encode("utf-8")

    def put_configmap_raw(
        self, name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0
    ) -> tuple[int, bytes]:
        if self.kill_ev.is_set():
            raise ConnectionResetError("killed")
        new_rv = self._next_rv()
        return 200, json.dumps({"metadata": {"name": name, "resourceVersion": str(new_rv)}}).encode("utf-8")


class TestCrashGateAndFailurePropagation(unittest.TestCase):
    def _make_phase_a_state(self) -> tuple[dict, dict]:
        acked: dict = {}
        rolling: dict = {}
        for idx, rname in enumerate(node_agent.ROLLING_KEYS):
            d = node_agent.make_cm_data(f"r{idx}", 0, 0)
            acked[rname] = {"data": d, "rv": 10 + idx, "cycle": 0}
            rolling[rname] = {"data": d, "rv": 10 + idx, "seq": 0}
        return acked, rolling

    def test_phase_a_post_only_never_satisfies_sigkill_gate(self) -> None:
        """POST-only in flight (put_in_flight == 0) must NEVER satisfy the Phase A SIGKILL gate."""
        release_block = threading.Event()
        put_calls = [0]
        post_calls = [0]
        lock = threading.Lock()
        orig_parse = node_agent.parse_acked_write_response

        class Client(_BaseFakeClient):
            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                with lock:
                    post_calls[0] += 1
                    n = post_calls[0]
                if n > 2:
                    # Keep POST actively on the wire (in_flight_writes > 0).
                    release_block.wait(timeout=2.0)
                    raise ConnectionResetError("aborted")
                return super().create_configmap_raw(name, data, cycle, timeout=timeout)

            def put_configmap_raw(
                self, name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0
            ) -> tuple[int, bytes]:
                return super().put_configmap_raw(name, data, cycle, rv=rv, timeout=timeout)

        def slow_parse_after_first_put(status: int, raw_body: bytes, context: str):
            res = orig_parse(status, raw_body, context)
            if "PUT" in context:
                with lock:
                    put_calls[0] += 1
                    n = put_calls[0]
                if n >= 2:
                    # Block AFTER HTTP returned and in_flight/put_in_flight were decremented!
                    release_block.wait(timeout=2.0)
            return res

        acked, rolling = self._make_phase_a_state()
        kill_called = [False]
        try:
            with mock.patch.object(node_agent, "parse_acked_write_response", side_effect=slow_parse_after_first_put):
                with self.assertRaises(RuntimeError) as ctx:
                    node_agent.run_kill_write_storm(
                        Client(),
                        cycle=1,
                        writes_per_cycle=2,
                        acked_ledger=acked,
                        rolling_state=rolling,
                        max_acked_rv=20,
                        trigger_kill=lambda: kill_called.__setitem__(0, True),
                        timeout_s=0.35,
                    )
        finally:
            release_block.set()

        self.assertFalse(kill_called[0], "SIGKILL must NOT fire when put_in_flight == 0")
        self.assertIn("put_in_flight=0", str(ctx.exception))

    def test_phase_a_fires_sigkill_when_put_in_flight(self) -> None:
        """Phase A SIGKILL triggers once acks>=target, put_acks>=1, and PUT is live on the wire."""
        client = _BaseFakeClient()
        put_calls = [0]
        lock = threading.Lock()
        orig_put = client.put_configmap_raw

        def put_then_hold(name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0):
            with lock:
                put_calls[0] += 1
                n = put_calls[0]
            if n >= 2:
                client.kill_ev.wait(timeout=5.0)
                raise ConnectionResetError("sigkill")
            return orig_put(name, data, cycle, rv=rv, timeout=timeout)

        client.put_configmap_raw = put_then_hold  # type: ignore[method-assign]
        acked, rolling = self._make_phase_a_state()
        killed = [False]

        def _kill() -> None:
            killed[0] = True
            client.kill_ev.set()

        res = node_agent.run_kill_write_storm(
            client,
            cycle=1,
            writes_per_cycle=2,
            acked_ledger=acked,
            rolling_state=rolling,
            max_acked_rv=20,
            trigger_kill=_kill,
            timeout_s=5.0,
        )
        self.assertTrue(killed[0])
        self.assertGreaterEqual(res["in_flight_at_kill"], 1)
        self.assertGreaterEqual(res["put_in_flight_at_kill"], 1)

    def test_phase_b_fsync_in_progress_does_not_inflate_in_flight_and_post_only_never_satisfies_gate(self) -> None:
        """HostLedger fsync in progress must NOT inflate in_flight/put_in_flight, and POST-only must NOT trigger cut."""
        release_block = threading.Event()
        lock = threading.Lock()
        post_calls = [0]
        put_ack_fsyncs = [0]

        class Client(_BaseFakeClient):
            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                with lock:
                    post_calls[0] += 1
                    n = post_calls[0]
                if n > 2:
                    # Keep POST actively on the wire so in_flight_writes > 0!
                    release_block.wait(timeout=3.0)
                    raise ConnectionResetError("stopped")
                return super().create_configmap_raw(name, data, cycle, timeout=timeout)

        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "2"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        power_cut_called = [False]

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            orig_fsync = ledger._append_fsync

            def blocking_put_ack_fsync(record: dict) -> None:
                if record.get("t") == "ack" and str(record.get("key", "")).startswith("cm-rolling-"):
                    with lock:
                        put_ack_fsyncs[0] += 1
                        n = put_ack_fsyncs[0]
                    if n >= 2:
                        # Block INSIDE HostLedger fsync AFTER HTTP PUT returned!
                        # If in_flight/put_in_flight were still incremented during fsync, the gate would fire!
                        release_block.wait(timeout=3.0)
                orig_fsync(record)

            ledger._append_fsync = blocking_put_ack_fsync  # type: ignore[method-assign]
            proc = _ControllablePopen(_make_ready_line("boot-aaa"))
            try:
                with mock.patch.object(runner, "ssh_stream", return_value=proc), mock.patch.object(
                    runner, "read_lima_boot_id", return_value="boot-aaa"
                ), mock.patch.object(
                    runner,
                    "hard_power_cut_and_boot",
                    side_effect=lambda *a, **kw: (power_cut_called.__setitem__(0, True), "boot-bbb")[1],
                ), mock.patch.object(
                    node_agent.K8sClient, "from_kubeconfig", return_value=Client()
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        harness.run_powercut_cycle(
                            runner,
                            cycle=1,
                            remote_work="/var/tmp/base/rk-crash-run-test",
                            remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                            host_ledger=ledger,
                            host_tmp_dir=td_path,
                            expected_pod_uid="uid-1",
                            args=args,
                            verify_only=False,
                            prior_cycle_wrote=False,
                            active_procs=[],
                            gate_timeout_s=0.4,
                        )
            finally:
                release_block.set()

        self.assertFalse(power_cut_called[0], "power cut must NOT fire while PUT is only in fsync (put_in_flight==0)")
        self.assertIn("put_in_flight=0", str(ctx.exception))

    def _run_phase_b_with_cut_behavior(self, cut_fn, *, boot_after: str = "boot-bbb"):
        """Helper to run Phase B up to a real PUT-in-flight power cut with custom cut_fn(proc, client, runner, before_stop)."""
        client = _BaseFakeClient()
        lock = threading.Lock()
        put_calls = [0]
        orig_put = client.put_configmap_raw

        def put_then_hold(name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0):
            with lock:
                put_calls[0] += 1
                n = put_calls[0]
            if n >= 2:
                client.kill_ev.wait(timeout=5.0)
                raise ConnectionResetError("powercut")
            return orig_put(name, data, cycle, rv=rv, timeout=timeout)

        client.put_configmap_raw = put_then_hold  # type: ignore[method-assign]
        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "2"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        proc = _ControllablePopen(_make_ready_line("boot-aaa"))
        boot_ids = ["boot-aaa", boot_after]

        def fake_cut(*a, before_stop=None, **kw):
            return cut_fn(proc, client, runner, before_stop)

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            with mock.patch.object(runner, "ssh_stream", return_value=proc), mock.patch.object(
                runner, "read_lima_boot_id", side_effect=boot_ids
            ), mock.patch.object(
                runner, "hard_power_cut_and_boot", side_effect=fake_cut
            ), mock.patch.object(
                node_agent.K8sClient, "from_kubeconfig", return_value=client
            ):
                return harness.run_powercut_cycle(
                    runner,
                    cycle=1,
                    remote_work="/var/tmp/base/rk-crash-run-test",
                    remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                    host_ledger=ledger,
                    host_tmp_dir=td_path,
                    expected_pod_uid="uid-1",
                    args=args,
                    verify_only=False,
                    prior_cycle_wrote=False,
                    active_procs=[],
                    gate_timeout_s=5.0,
                )

    def test_phase_b_abrupt_powercut_with_put_in_flight_succeeds(self) -> None:
        """Sanity check: genuine abrupt SSH disconnect (rc=255) AFTER cut_issued_at with PUT in flight passes."""
        def genuine_cut(proc, client, runner, before_stop):
            if before_stop is not None:
                before_stop()
            runner.last_stop_issued_at = time.monotonic()
            time.sleep(0.01)
            client.kill_ev.set()
            proc.finish(255)
            return "boot-bbb"

        rec, _acks = self._run_phase_b_with_cut_behavior(genuine_cut)
        self.assertGreaterEqual(rec["put_in_flight_at_cut"], 1)
        self.assertGreaterEqual(rec["in_flight_at_cut"], 1)
        self.assertEqual(rec["worker_rc_after_cut"], 255)

    def test_phase_b_worker_exiting_between_poll_and_stop_f_fails(self) -> None:
        """Worker dying in the window between initial proc.poll() and limactl stop -f MUST fail the cycle."""
        # Case 1: Worker dies before before_stop() runs -> caught immediately before limactl stop -f.
        def exit_before_stop_hook(proc, client, runner, before_stop):
            proc.finish(255)
            time.sleep(0.03)  # let drain_stdout observe EOF
            client.kill_ev.set()
            if before_stop is not None:
                before_stop()
            return "boot-bbb"

        with self.assertRaises(RuntimeError) as ctx1:
            self._run_phase_b_with_cut_behavior(exit_before_stop_hook)
        self.assertIn("immediately before limactl stop -f", str(ctx1.exception))

        # Case 2: Even if before_stop wasn't invoked, eof_at < last_stop_issued_at MUST still fail!
        def eof_precedes_stop_timestamp(proc, client, runner, before_stop):
            proc.finish(255)
            time.sleep(0.03)  # drain_stdout records eof_at BEFORE limactl stop -f timestamp
            runner.last_stop_issued_at = time.monotonic()
            client.kill_ev.set()
            return "boot-bbb"

        with self.assertRaises(RuntimeError) as ctx2:
            self._run_phase_b_with_cut_behavior(eof_precedes_stop_timestamp)
        self.assertIn("BEFORE limactl stop -f", str(ctx2.exception))

    def test_phase_b_worker_clean_exit_status_0_fails(self) -> None:
        """Worker exiting cleanly with status 0 during power cut MUST fail the cycle."""
        def clean_exit_cut(proc, client, runner, before_stop):
            if before_stop is not None:
                before_stop()
            runner.last_stop_issued_at = time.monotonic()
            time.sleep(0.01)
            client.kill_ev.set()
            proc.finish(0)
            return "boot-bbb"

        with self.assertRaises(RuntimeError) as ctx:
            self._run_phase_b_with_cut_behavior(clean_exit_cut)
        self.assertIn("exited cleanly (rc=0)", str(ctx.exception))

    def test_phase_b_worker_error_sentinel_fails(self) -> None:
        """Worker emitting an error event sentinel during power cut MUST fail the cycle."""
        def error_event_cut(proc, client, runner, before_stop):
            if before_stop is not None:
                before_stop()
            runner.last_stop_issued_at = time.monotonic()
            proc.stdout.push(json.dumps({"event": "error", "cycle": 1, "error": "server crashed"}) + "\n")
            time.sleep(0.02)
            client.kill_ev.set()
            proc.finish(1)
            return "boot-bbb"

        with self.assertRaises(RuntimeError) as ctx:
            self._run_phase_b_with_cut_behavior(error_event_cut)
        self.assertIn("error", str(ctx.exception))

    def test_5000_digit_rv_on_http_201_fails_both_phases_immediately(self) -> None:
        """A 5,000-digit resourceVersion on HTTP 201 must fail BOTH Phase A and Phase B immediately."""
        huge_201 = json.dumps({"metadata": {"name": "cm-huge", "resourceVersion": "9" * 5000}}).encode("utf-8")

        class HugeRvClient(_BaseFakeClient):
            def __init__(self) -> None:
                super().__init__()
                self._sent_huge = False

            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                with self._lock:
                    if not self._sent_huge:
                        self._sent_huge = True
                        return 201, huge_201
                return super().create_configmap_raw(name, data, cycle, timeout=timeout)

        # Phase A
        acked, rolling = self._make_phase_a_state()
        kill_called = [False]
        with self.assertRaises(RuntimeError) as ctx_a:
            node_agent.run_kill_write_storm(
                HugeRvClient(),
                cycle=1,
                writes_per_cycle=4,
                acked_ledger=acked,
                rolling_state=rolling,
                max_acked_rv=20,
                trigger_kill=lambda: kill_called.__setitem__(0, True),
                timeout_s=5.0,
            )
        self.assertFalse(kill_called[0])
        self.assertIn("non-u64 resourceVersion", str(ctx_a.exception))

        # Phase B
        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "4"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        cut_called = [False]
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            with mock.patch.object(runner, "ssh_stream", return_value=_ControllablePopen(_make_ready_line())), mock.patch.object(
                runner, "read_lima_boot_id", return_value="boot-aaa"
            ), mock.patch.object(
                runner,
                "hard_power_cut_and_boot",
                side_effect=lambda *a, **kw: (cut_called.__setitem__(0, True), "boot-bbb")[1],
            ), mock.patch.object(
                node_agent.K8sClient, "from_kubeconfig", return_value=HugeRvClient()
            ):
                with self.assertRaises(RuntimeError) as ctx_b:
                    harness.run_powercut_cycle(
                        runner,
                        cycle=1,
                        remote_work="/var/tmp/base/rk-crash-run-test",
                        remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                        host_ledger=ledger,
                        host_tmp_dir=td_path,
                        expected_pod_uid="uid-1",
                        args=args,
                        verify_only=False,
                        prior_cycle_wrote=False,
                        active_procs=[],
                        gate_timeout_s=5.0,
                    )
        self.assertFalse(cut_called[0])
        self.assertIn("non-u64 resourceVersion", str(ctx_b.exception))

    def test_host_ledger_fsync_oserror_fails_cycle_immediately(self) -> None:
        """An OSError from HostLedger journal write/fsync in one writer must fail the cycle immediately."""
        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "4"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        cut_called = [False]
        lock = threading.Lock()
        failed_once = [False]

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            orig_fsync = ledger._append_fsync

            def flaky_fsync(record: dict) -> None:
                if record.get("t") in ("intent", "ack"):
                    with lock:
                        if not failed_once[0]:
                            failed_once[0] = True
                            raise OSError(errno.ENOSPC, "simulated fsync disk full")
                orig_fsync(record)

            ledger._append_fsync = flaky_fsync  # type: ignore[method-assign]
            with mock.patch.object(runner, "ssh_stream", return_value=_ControllablePopen(_make_ready_line())), mock.patch.object(
                runner, "read_lima_boot_id", return_value="boot-aaa"
            ), mock.patch.object(
                runner,
                "hard_power_cut_and_boot",
                side_effect=lambda *a, **kw: (cut_called.__setitem__(0, True), "boot-bbb")[1],
            ), mock.patch.object(
                node_agent.K8sClient, "from_kubeconfig", return_value=_BaseFakeClient()
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    harness.run_powercut_cycle(
                        runner,
                        cycle=1,
                        remote_work="/var/tmp/base/rk-crash-run-test",
                        remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                        host_ledger=ledger,
                        host_tmp_dir=td_path,
                        expected_pod_uid="uid-1",
                        args=args,
                        verify_only=False,
                        prior_cycle_wrote=False,
                        active_procs=[],
                        gate_timeout_s=5.0,
                    )
        self.assertFalse(cut_called[0])
        self.assertIn("OSError", str(ctx.exception))
        self.assertIn("simulated fsync disk full", str(ctx.exception))

    def test_phase_a_unexpected_writer_exception_fails_cycle_immediately(self) -> None:
        """Any unexpected exception in one Phase A writer must abort and fail the cycle (never masked)."""
        class FailingOneWriterClient(_BaseFakeClient):
            def __init__(self) -> None:
                super().__init__()
                self._failed = False

            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                with self._lock:
                    if not self._failed:
                        self._failed = True
                        raise ValueError("unexpected writer crash")
                return super().create_configmap_raw(name, data, cycle, timeout=timeout)

        acked, rolling = self._make_phase_a_state()
        kill_called = [False]
        with self.assertRaises(RuntimeError) as ctx:
            node_agent.run_kill_write_storm(
                FailingOneWriterClient(),
                cycle=1,
                writes_per_cycle=4,
                acked_ledger=acked,
                rolling_state=rolling,
                max_acked_rv=20,
                trigger_kill=lambda: kill_called.__setitem__(0, True),
                timeout_s=5.0,
            )
        self.assertFalse(kill_called[0])
        self.assertIn("ValueError", str(ctx.exception))
        self.assertIn("unexpected writer crash", str(ctx.exception))

    def test_phase_b_ssh_alive_after_stop_f_fails_instead_of_accepting_sigterm(self) -> None:
        """P1-1: SSH process still alive after limactl stop -f must FAIL instead of accepting our own SIGTERM (-15)."""
        client = _BaseFakeClient()
        lock = threading.Lock()
        put_calls = [0]
        orig_put = client.put_configmap_raw

        def put_then_hold(name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0):
            with lock:
                put_calls[0] += 1
                n = put_calls[0]
            if n >= 2:
                client.kill_ev.wait(timeout=5.0)
                raise ConnectionResetError("powercut")
            return orig_put(name, data, cycle, rv=rv, timeout=timeout)

        client.put_configmap_raw = put_then_hold  # type: ignore[method-assign]
        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "2"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        proc = _StubbornPopen(_make_ready_line("boot-aaa"))

        def cut_leaving_ssh_alive(*a, before_stop=None, **kw):
            if before_stop is not None:
                before_stop()
            runner.last_stop_issued_at = time.monotonic()
            time.sleep(0.01)
            client.kill_ev.set()
            # Intentionally do NOT call proc.finish(...) — fake SSH stays alive after limactl stop -f!
            return "boot-bbb"

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            with mock.patch.object(runner, "ssh_stream", return_value=proc), mock.patch.object(
                runner, "read_lima_boot_id", side_effect=["boot-aaa", "boot-bbb"]
            ), mock.patch.object(
                runner, "hard_power_cut_and_boot", side_effect=cut_leaving_ssh_alive
            ), mock.patch.object(
                node_agent.K8sClient, "from_kubeconfig", return_value=client
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    harness.run_powercut_cycle(
                        runner,
                        cycle=1,
                        remote_work="/var/tmp/base/rk-crash-run-test",
                        remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                        host_ledger=ledger,
                        host_tmp_dir=td_path,
                        expected_pod_uid="uid-1",
                        args=args,
                        verify_only=False,
                        prior_cycle_wrote=False,
                        active_procs=[],
                        gate_timeout_s=5.0,
                        ssh_exit_timeout_s=0.2,
                    )
        self.assertIn("did not exit independently", str(ctx.exception))
        # Cleanup finally block must still have reaped the hung SSH process AFTER failing the cycle.
        self.assertTrue(proc.terminate_called)
        self.assertEqual(proc.returncode, -15)

    def test_phase_b_http_500_between_preliminary_gate_and_before_stop_fails(self) -> None:
        """P1-2: HTTP 500 returned between preliminary gate and before_stop (with PUT active) MUST fail the cycle."""
        inject_500_ev = threading.Event()
        http_500_returned_ev = threading.Event()
        lock = threading.Lock()
        post_calls = [0]
        put_calls = [0]
        injected = [False]

        class PreStop500Client(_BaseFakeClient):
            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                with lock:
                    post_calls[0] += 1
                    n = post_calls[0]
                if n > 2:
                    # Wait until we are in the window between the preliminary gate and before_stop().
                    inject_500_ev.wait(timeout=5.0)
                    with lock:
                        if not injected[0]:
                            injected[0] = True
                            http_500_returned_ev.set()
                            return 500, b'{"message":"injected internal server error before stop -f"}'
                    self.kill_ev.wait(timeout=5.0)
                    raise ConnectionResetError("powercut")
                return super().create_configmap_raw(name, data, cycle, timeout=timeout)

            def put_configmap_raw(
                self, name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0
            ) -> tuple[int, bytes]:
                with lock:
                    put_calls[0] += 1
                    n = put_calls[0]
                if n >= 2:
                    # Keep PUT actively on the wire across the preliminary gate and before_stop().
                    self.kill_ev.wait(timeout=5.0)
                    raise ConnectionResetError("powercut")
                return super().put_configmap_raw(name, data, cycle, rv=rv, timeout=timeout)

        client = PreStop500Client()
        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "2"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        proc = _ControllablePopen(_make_ready_line("boot-aaa"))

        def cut_with_pre_stop_500(*a, before_stop=None, **kw):
            # Trigger HTTP 500 right now: AFTER preliminary gate passed, BEFORE before_stop() runs!
            inject_500_ev.set()
            if not http_500_returned_ev.wait(timeout=2.0):
                raise AssertionError("POST worker did not inject HTTP 500")
            # Give the writer a brief moment to classify the 500 (even if before_stop raced it,
            # rpc_returned_at < cut_issued_at still catches it!).
            time.sleep(0.03)
            try:
                if before_stop is not None:
                    before_stop()
                runner.last_stop_issued_at = time.monotonic()
                time.sleep(0.01)
                proc.finish(255)
            finally:
                client.kill_ev.set()
            return "boot-bbb"

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            try:
                with mock.patch.object(runner, "ssh_stream", return_value=proc), mock.patch.object(
                    runner, "read_lima_boot_id", side_effect=["boot-aaa", "boot-bbb"]
                ), mock.patch.object(
                    runner, "hard_power_cut_and_boot", side_effect=cut_with_pre_stop_500
                ), mock.patch.object(
                    node_agent.K8sClient, "from_kubeconfig", return_value=client
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        harness.run_powercut_cycle(
                            runner,
                            cycle=1,
                            remote_work="/var/tmp/base/rk-crash-run-test",
                            remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                            host_ledger=ledger,
                            host_tmp_dir=td_path,
                            expected_pod_uid="uid-1",
                            args=args,
                            verify_only=False,
                            prior_cycle_wrote=False,
                            active_procs=[],
                            gate_timeout_s=5.0,
                        )
            finally:
                inject_500_ev.set()
                client.kill_ev.set()

        self.assertIn("HTTP 500", str(ctx.exception))

    def test_phase_a_stalled_writer_outliving_join_deadline_fails(self) -> None:
        """P1-3 (Phase A): Any writer thread still alive after the join deadline MUST fail the cycle."""
        release_stalled = threading.Event()
        stalled = threading.Event()  # the gate needs a PUT ack: held back until a POST writer hangs
        stalled_thread: list[threading.Thread | None] = [None]
        lock = threading.Lock()
        post_calls = [0]
        put_calls = [0]

        class StalledPostClient(_BaseFakeClient):
            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                with lock:
                    post_calls[0] += 1
                    n = post_calls[0]
                if n == 3:
                    stalled_thread[0] = threading.current_thread()
                    stalled.set()
                    # Stall beyond writer_join_timeout_s even after SIGKILL is fired!
                    release_stalled.wait(timeout=5.0)
                    raise ConnectionResetError("late unblock")
                return super().create_configmap_raw(name, data, cycle, timeout=timeout)

            def put_configmap_raw(
                self, name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0
            ) -> tuple[int, bytes]:
                with lock:
                    put_calls[0] += 1
                    n = put_calls[0]
                if n >= 2:
                    self.kill_ev.wait(timeout=5.0)
                    raise ConnectionResetError("sigkill")
                stalled.wait(timeout=5.0)
                return super().put_configmap_raw(name, data, cycle, rv=rv, timeout=timeout)

        client = StalledPostClient()
        acked, rolling = self._make_phase_a_state()
        try:
            with self.assertRaises(RuntimeError) as ctx:
                node_agent.run_kill_write_storm(
                    client,
                    cycle=1,
                    writes_per_cycle=2,
                    acked_ledger=acked,
                    rolling_state=rolling,
                    max_acked_rv=20,
                    trigger_kill=client.kill_ev.set,
                    timeout_s=5.0,
                    writer_join_timeout_s=0.2,
                )
        finally:
            release_stalled.set()
            client.kill_ev.set()
            if stalled_thread[0] is not None:
                stalled_thread[0].join(timeout=2.0)

        self.assertIn("writer thread(s) still alive", str(ctx.exception))

    def test_phase_b_stalled_writer_outliving_join_deadline_fails(self) -> None:
        """P1-3 (Phase B): Any writer thread still alive after the join deadline MUST fail the cycle."""
        release_stalled = threading.Event()
        stalled = threading.Event()  # the gate needs a PUT ack: held back until a POST writer hangs
        stalled_thread: list[threading.Thread | None] = [None]
        lock = threading.Lock()
        post_calls = [0]
        put_calls = [0]

        class StalledPhaseBClient(_BaseFakeClient):
            def create_configmap_raw(self, name: str, data: dict, cycle: int, timeout: float = 10.0) -> tuple[int, bytes]:
                with lock:
                    post_calls[0] += 1
                    n = post_calls[0]
                if n == 3:
                    stalled_thread[0] = threading.current_thread()
                    stalled.set()
                    # Stall beyond writer_join_timeout_s even after power cut!
                    release_stalled.wait(timeout=5.0)
                    raise ConnectionResetError("late unblock")
                return super().create_configmap_raw(name, data, cycle, timeout=timeout)

            def put_configmap_raw(
                self, name: str, data: dict, cycle: int, rv: str | None = None, timeout: float = 10.0
            ) -> tuple[int, bytes]:
                with lock:
                    put_calls[0] += 1
                    n = put_calls[0]
                if n >= 2:
                    self.kill_ev.wait(timeout=5.0)
                    raise ConnectionResetError("powercut")
                stalled.wait(timeout=5.0)
                return super().put_configmap_raw(name, data, cycle, rv=rv, timeout=timeout)

        client = StalledPhaseBClient()
        ap = harness.build_parser()
        args = ap.parse_args(["--kill-cycles", "0", "--powercut-cycles", "1", "--powercut-writes", "2"])
        runner = harness.RemoteRunner("target-host", "target-vm", "limactl")
        proc = _ControllablePopen(_make_ready_line("boot-aaa"))

        def genuine_cut(*a, before_stop=None, **kw):
            if before_stop is not None:
                before_stop()
            runner.last_stop_issued_at = time.monotonic()
            time.sleep(0.01)
            client.kill_ev.set()
            proc.finish(255)
            return "boot-bbb"

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            (td_path / "admin.kubeconfig").write_text("dummy")
            ledger = harness.HostLedger(td_path / "ledger.jsonl")
            try:
                with mock.patch.object(runner, "ssh_stream", return_value=proc), mock.patch.object(
                    runner, "read_lima_boot_id", side_effect=["boot-aaa", "boot-bbb"]
                ), mock.patch.object(
                    runner, "hard_power_cut_and_boot", side_effect=genuine_cut
                ), mock.patch.object(
                    node_agent.K8sClient, "from_kubeconfig", return_value=client
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        harness.run_powercut_cycle(
                            runner,
                            cycle=1,
                            remote_work="/var/tmp/base/rk-crash-run-test",
                            remote_bin="/var/tmp/base/rk-crash-run-test/bin",
                            host_ledger=ledger,
                            host_tmp_dir=td_path,
                            expected_pod_uid="uid-1",
                            args=args,
                            verify_only=False,
                            prior_cycle_wrote=False,
                            active_procs=[],
                            gate_timeout_s=5.0,
                            writer_join_timeout_s=0.2,
                        )
            finally:
                release_stalled.set()
                client.kill_ev.set()
                if stalled_thread[0] is not None:
                    stalled_thread[0].join(timeout=2.0)

        self.assertIn("writer thread(s) still alive", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
