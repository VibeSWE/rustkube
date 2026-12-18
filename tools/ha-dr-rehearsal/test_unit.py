"""Offline unit and boundary tests for `tools/ha-dr-rehearsal`.

Runs without RustKube binaries, K3s, network access, or root privileges.
Must pass identically under `PYTHONOPTIMIZE=0`, `1`, and `2`.
"""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import helpers as h  # noqa: E402


class TestSafetyGuards(unittest.TestCase):
    def test_disposable_k3s_env_required(self) -> None:
        for env in ({}, {"DISPOSABLE_K3S_VM": "0"}, {"DISPOSABLE_K3S_VM": "true"}):
            with self.assertRaises(h.RehearsalError):
                h.ensure_disposable_k3s_allowed(env)
        h.ensure_disposable_k3s_allowed({"DISPOSABLE_K3S_VM": "1"})

    def test_safe_k3s_data_dir_containment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-dr-unit-") as tmp:
            root = Path(tmp) / "work"
            root.mkdir()
            inside = root / "k3s"
            self.assertEqual(h.ensure_safe_k3s_data_dir(inside, root), inside.resolve())
            with self.assertRaises(h.RehearsalError):
                h.ensure_safe_k3s_data_dir(root, root)
            with self.assertRaises(h.RehearsalError):
                h.ensure_safe_k3s_data_dir(root / ".." / "escape", root)
            with self.assertRaises(h.RehearsalError):
                h.ensure_safe_k3s_data_dir(Path("/var/lib/rancher/k3s"), root)
            with self.assertRaises(h.RehearsalError):
                h.ensure_safe_k3s_data_dir(Path("/etc/rancher/k3s/sub"), root)
            link = root / "link"
            outside = Path(tmp) / "outside"
            outside.mkdir()
            link.symlink_to(outside)
            with self.assertRaises(h.RehearsalError):
                h.ensure_safe_k3s_data_dir(link, root)

    def test_clean_subprocess_env_scrubs_kubeconfig(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "KUBECONFIG": "/home/user/.kube/config",
            "KUBERNETES_MASTER": "https://prod.example:6443",
            "KUBECONTEXT": "homelab",
            "K3S_KUBECONFIG_OUTPUT": "/etc/rancher/k3s/k3s.yaml",
            "K3S_DATA_DIR": "/var/lib/rancher/k3s",
            "K3S_URL": "https://example.invalid:6443",
            "K3S_CONFIG_FILE": "/etc/rancher/k3s/config.yaml",
            "KUBERNETES_SERVICE_HOST": "example.invalid",
            "HOME": "/home/user",
        }
        cleaned = h.clean_subprocess_env(base, extra={"CUSTOM": "1"})
        self.assertEqual(cleaned, {"PATH": "/usr/bin", "HOME": "/home/user", "CUSTOM": "1"})

    def test_validate_k3s_mode(self) -> None:
        self.assertEqual(
            h.validate_k3s_mode(k3s_bin=None, require_k3s=False, allow_without_k3s=False, env={}),
            h.K3S_MODE_PRECHECK,
        )
        with self.assertRaises(h.RehearsalError):
            h.validate_k3s_mode(k3s_bin=None, require_k3s=True, allow_without_k3s=False, env={"DISPOSABLE_K3S_VM": "1"})
        with self.assertRaises(h.RehearsalError):
            h.validate_k3s_mode(k3s_bin=None, require_k3s=True, allow_without_k3s=True, env={})
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "k3s"
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)
            with self.assertRaises(h.RehearsalError):
                h.validate_k3s_mode(k3s_bin=str(fake), require_k3s=True, allow_without_k3s=False, env={})
            self.assertEqual(
                h.validate_k3s_mode(
                    k3s_bin=str(fake),
                    require_k3s=True,
                    allow_without_k3s=False,
                    env={"DISPOSABLE_K3S_VM": "1"},
                ),
                h.K3S_MODE_LIVE,
            )
            fake.chmod(0o644)
            with self.assertRaises(h.RehearsalError):
                h.validate_k3s_mode(
                    k3s_bin=str(fake),
                    require_k3s=False,
                    allow_without_k3s=False,
                    env={"DISPOSABLE_K3S_VM": "1"},
                )
            k3s_dir = Path(tmp) / "k3s-dir"
            k3s_dir.mkdir(mode=0o755)
            with self.assertRaises(h.RehearsalError) as ctx:
                h.validate_k3s_mode(
                    k3s_bin=str(k3s_dir),
                    require_k3s=True,
                    allow_without_k3s=False,
                    env={"DISPOSABLE_K3S_VM": "1"},
                )
            self.assertIn("directory", str(ctx.exception))


class TestSyntheticFixture(unittest.TestCase):
    def test_build_synthetic_k3s_snapshot_contains_expected_keys(self) -> None:
        raw, meta = h.build_synthetic_k3s_snapshot("deadbeef")
        # Valid 32-byte SHA-256 trailer
        self.assertGreater(len(raw), 4096)
        self.assertEqual(h.sha256_bytes(raw[:-32]), raw[-32:].hex())
        fx_mod = h.load_fixture_module()
        keys = fx_mod.read_etcd_keys(raw)
        for want in (
            b"/registry/namespaces/default",
            f"/registry/namespaces/{h.NS}".encode(),
            b"/registry/configmaps/default/kube-root-ca.crt",
            f"/registry/configmaps/{h.NS}/kube-root-ca.crt".encode(),
            f"/registry/configmaps/{h.NS}/pre-cutover-cm".encode(),
            f"/registry/secrets/{h.NS}/pre-cutover-secret".encode(),
            f"/registry/serviceaccounts/{h.NS}/{h.LEGACY_SA}".encode(),
            f"/registry/secrets/{h.NS}/{h.LEGACY_SECRET}".encode(),
            meta.bootstrap_key.encode(),
        ):
            self.assertIn(want, keys, f"missing expected key {want!r}")
        self.assertEqual(meta.old_legacy_token.count("."), 2)
        self.assertEqual(meta.old_legacy_token_sha256, h.sha256_bytes(meta.old_legacy_token))


class TestVolumeBackup(unittest.TestCase):
    def test_backup_restore_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-dr-vol-") as tmp:
            root = Path(tmp)
            src = root / "app-data-pv"
            src.mkdir()
            (src / "records.txt").write_text("row-1\nrow-2\n", encoding="utf-8")
            (src / "sub").mkdir()
            (src / "sub" / "state.bin").write_bytes(b"\x00\x01\x02\xff")

            archive = root / "backup" / "vol.tar"
            manifest = root / "backup" / "vol.manifest.json"
            m = h.backup_volume_dir(src, archive, manifest)
            self.assertEqual(m["file_count"], 2)
            self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o600)

            dest = root / "restored"
            h.restore_volume_dir(archive, manifest, dest)
            self.assertEqual((dest / "records.txt").read_text(encoding="utf-8"), "row-1\nrow-2\n")
            self.assertEqual((dest / "sub" / "state.bin").read_bytes(), b"\x00\x01\x02\xff")

            # Tamper with restored file
            (dest / "records.txt").write_text("corrupted", encoding="utf-8")
            with self.assertRaises(h.RehearsalError):
                h.verify_volume_dir(dest, m)

            # Tamper with backup archive
            bad = bytearray(archive.read_bytes())
            bad[0] ^= 0xFF
            archive.write_bytes(bytes(bad))
            with self.assertRaises(h.RehearsalError):
                h.restore_volume_dir(archive, manifest, root / "restored2")

    def test_backup_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "vol"
            src.mkdir()
            (src / "link").symlink_to("/etc/passwd")
            with self.assertRaises(h.RehearsalError):
                h.backup_volume_dir(src, root / "a.tar", root / "m.json")


class TestMountedReader(unittest.TestCase):
    def test_offline_image_references_its_layer(self) -> None:
        raw = h.make_reader_image(b"test executable", "x86_64")
        with tarfile.open(fileobj=io.BytesIO(raw)) as image:
            manifest, = json.load(image.extractfile("manifest.json"))
            self.assertEqual(manifest["RepoTags"], [h.READER_IMAGE])
            config = image.extractfile(manifest["Config"]).read()
            self.assertEqual(manifest["Config"], h.sha256_bytes(config) + ".json")
            layer = image.extractfile(manifest["Layers"][0]).read()
            self.assertEqual(json.loads(config)["rootfs"]["diff_ids"], ["sha256:" + h.sha256_bytes(layer)])
        with tarfile.open(fileobj=io.BytesIO(layer)) as root:
            self.assertTrue(root.getmember("busybox").mode & 0o111)
            self.assertEqual(root.extractfile("busybox").read(), b"test executable")

    def test_pod_must_read_expected_bytes_on_storage_node(self) -> None:
        digest = h.sha256_bytes("recovered bytes")
        result = {"exitCode": 0, "message": f"{digest}  /data/records.txt\n"}
        pod = {
            "spec": {"nodeName": h.PV_NODE},
            "status": {"phase": "Succeeded", "containerStatuses": [
                {"name": "reader", "state": {"terminated": result}},
            ]},
        }
        h.verify_reader_pod(pod, digest)
        with self.assertRaises(h.RehearsalError):
            h.verify_reader_pod(pod, h.sha256_bytes("other data"))
        result["exitCode"] = 1
        with self.assertRaises(h.RehearsalError):
            h.verify_reader_pod(pod, digest)
        result["exitCode"] = 0
        pod["spec"]["nodeName"] = "other-node"
        with self.assertRaises(h.RehearsalError):
            h.verify_reader_pod(pod, digest)


class TestRedactionAndDigests(unittest.TestCase):
    def test_redact_secrets_strips_raw_and_b64(self) -> None:
        secret = "super-secret-value-12345"
        b64 = base64.b64encode(secret.encode()).decode()
        text = f"err raw={secret} enc={b64} ok=yes"
        cleaned = h.redact_secrets(text, [secret, "short"])
        self.assertNotIn(secret, cleaned)
        self.assertNotIn(b64, cleaned)
        self.assertIn("<redacted>", cleaned)
        self.assertIn("<redacted-b64>", cleaned)
        self.assertIn("ok=yes", cleaned)

    def test_payload_digest_secret_does_not_leak_plaintext(self) -> None:
        raw = "my-top-secret-token"
        obj = {"data": {"pw": base64.b64encode(raw.encode()).decode()}}
        dig = h.payload_digest("Secret", obj)
        self.assertEqual(len(dig), 64)
        self.assertNotIn(raw, dig)
        self.assertEqual(dig, h.payload_digest("secret", obj))


class TestConcurrentCut(unittest.TestCase):
    def test_cut_classifier(self) -> None:
        writes = [
            h.ConcurrentWrite("w-before", "v1", acked_before_cut=True, resource_version=10),
            h.ConcurrentWrite("w-rv-in", "v2", acked_before_cut=False, resource_version=12),
            h.ConcurrentWrite("w-rv-after", "v3", acked_before_cut=False, resource_version=13),
            h.ConcurrentWrite("w-overlap-in", "v4", acked_before_cut=False, resource_version=None),
            h.ConcurrentWrite("w-overlap-out", "v5", acked_before_cut=False, resource_version=None),
        ]
        res = h.verify_concurrent_cut(
            writes,
            {"w-before": "v1", "w-rv-in": "v2", "w-overlap-in": "v4"},
            snapshot_head_rev=12,
        )
        self.assertTrue(res["ok"])
        self.assertEqual((res["present"], res["absent"]), (3, 2))

        bad_missing = h.verify_concurrent_cut(writes, {"w-rv-in": "v2"}, snapshot_head_rev=12)
        self.assertFalse(bad_missing["ok"])
        self.assertEqual(bad_missing["missing"], ["w-before"])

        bad_unexpected = h.verify_concurrent_cut(
            writes, {"w-before": "v1", "w-rv-in": "v2", "w-rv-after": "v3"}, snapshot_head_rev=12
        )
        self.assertFalse(bad_unexpected["ok"])
        self.assertEqual(bad_unexpected["unexpected"], ["w-rv-after"])

        bad_mismatch = h.verify_concurrent_cut(
            writes, {"w-before": "WRONG", "w-rv-in": "v2"}, snapshot_head_rev=12
        )
        self.assertFalse(bad_mismatch["ok"])
        self.assertEqual(bad_mismatch["mismatched"], ["w-before"])


class TestReportEvaluation(unittest.TestCase):
    def test_full_proof_requires_live_k3s(self) -> None:
        checks = [h.CheckRecord("c1", True, "ok")]
        rep, rc = h.evaluate_report(
            checks=checks,
            k3s_rollback_mode=h.K3S_MODE_LIVE,
            k3s_boot_executed=True,
            volume_read_mode=h.K3S_POD_READ,
            shutdown_issues=[],
            allow_without_k3s=False,
        )
        self.assertEqual(rc, h.EXIT_OK)
        self.assertTrue(rep["counts_for_full_proof"])
        self.assertEqual(rep["outcome"], "pass")
        self.assertEqual(rep["pending_steps"], [])

    def test_live_boot_with_only_a_host_read_fails(self) -> None:
        rep, rc = h.evaluate_report(
            checks=[h.CheckRecord("host-digest", True)],
            k3s_rollback_mode=h.K3S_MODE_LIVE,
            k3s_boot_executed=True,
            volume_read_mode="direct-host-file",
            shutdown_issues=[],
            allow_without_k3s=True,
        )
        self.assertEqual(rc, h.EXIT_FAIL)
        self.assertFalse(rep["counts_for_full_proof"])
        self.assertEqual(rep["pending_steps"], ["k3s-volume-read-verify"])

    def test_precheck_only_never_counts_for_full_proof(self) -> None:
        checks = [h.CheckRecord("c1", True, "ok")]
        rep, rc = h.evaluate_report(
            checks=checks,
            k3s_rollback_mode=h.K3S_MODE_PRECHECK,
            k3s_boot_executed=False,
            volume_read_mode="direct-host-file",
            shutdown_issues=[],
            allow_without_k3s=False,
        )
        self.assertEqual(rc, h.EXIT_PARTIAL_NO_K3S)
        self.assertFalse(rep["counts_for_full_proof"])
        self.assertTrue(rep["all_executed_passed"])
        self.assertEqual(rep["outcome"], "partial-pass-no-k3s")
        self.assertEqual(tuple(rep["pending_steps"]), h.PENDING_K3S_STEPS)

        rep2, rc2 = h.evaluate_report(
            checks=checks,
            k3s_rollback_mode=h.K3S_MODE_PRECHECK,
            k3s_boot_executed=False,
            volume_read_mode="direct-host-file",
            shutdown_issues=[],
            allow_without_k3s=True,
        )
        self.assertEqual(rc2, h.EXIT_OK)
        self.assertFalse(rep2["counts_for_full_proof"])

    def test_live_k3s_flag_without_boot_fails_full_proof(self) -> None:
        checks = [h.CheckRecord("c1", True, "ok")]
        rep, rc = h.evaluate_report(
            checks=checks,
            k3s_rollback_mode=h.K3S_MODE_LIVE,
            k3s_boot_executed=False,
            volume_read_mode="direct-host-file",
            shutdown_issues=[],
            allow_without_k3s=False,
        )
        self.assertEqual(rc, h.EXIT_PARTIAL_NO_K3S)
        self.assertFalse(rep["counts_for_full_proof"])

    def test_failure_overrides_allow_without_k3s(self) -> None:
        checks = [h.CheckRecord("c1", False, "boom")]
        rep, rc = h.evaluate_report(
            checks=checks,
            k3s_rollback_mode=h.K3S_MODE_PRECHECK,
            k3s_boot_executed=False,
            volume_read_mode="direct-host-file",
            shutdown_issues=[],
            allow_without_k3s=True,
        )
        self.assertEqual(rc, h.EXIT_FAIL)
        self.assertFalse(rep["counts_for_full_proof"])
        self.assertEqual(rep["outcome"], "fail")

    def test_unclean_shutdown_fails(self) -> None:
        checks = [h.CheckRecord("c1", True, "ok")]
        rep, rc = h.evaluate_report(
            checks=checks,
            k3s_rollback_mode=h.K3S_MODE_LIVE,
            k3s_boot_executed=True,
            volume_read_mode="direct-host-file",
            shutdown_issues=["voter 1 exited 1"],
            allow_without_k3s=False,
        )
        self.assertEqual(rc, h.EXIT_FAIL)
        self.assertFalse(rep["counts_for_full_proof"])


class TestWritePrivateAndParsing(unittest.TestCase):
    def test_write_private_mode_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sub" / "secret.json"
            h.write_private(p, json.dumps({"ok": True}))
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertEqual(json.loads(p.read_text()), {"ok": True})

    def test_parse_resource_version(self) -> None:
        self.assertEqual(h.parse_resource_version({"metadata": {"resourceVersion": "42"}}), 42)
        self.assertIsNone(h.parse_resource_version({"metadata": {"resourceVersion": "abc"}}))
        self.assertIsNone(h.parse_resource_version({}))

    def test_run_sh_refusal_replaces_provisional_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-dr-cli-") as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name in ("rustkube", "rustkube-server-single"):
                p = bin_dir / name
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)
            k3s_dir = root / "k3s"
            k3s_dir.mkdir(mode=0o755)
            report_path = root / "report.json"
            env = h.clean_subprocess_env(os.environ, extra={"DISPOSABLE_K3S_VM": "1"})
            res = subprocess.run(
                [
                    "bash",
                    str(HERE / "run.sh"),
                    "--bin-dir",
                    str(bin_dir),
                    "--k3s-bin",
                    str(k3s_dir),
                    "--require-k3s",
                    "--report-out",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(res.returncode, h.EXIT_USAGE, res.stderr)
            self.assertTrue(report_path.is_file())
            self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)
            rep = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(rep["outcome"], "fail")
            self.assertEqual(rep["k3s_rollback_mode"], "refused")
            self.assertFalse(rep["counts_for_full_proof"])
            self.assertIn("directory", rep.get("error", ""))


class TestWorkflowContract(unittest.TestCase):
    def test_ha_dr_workflow_fetches_k3s_into_dir_and_reclaims_report(self) -> None:
        wf = (HERE.parents[1] / ".github" / "workflows" / "ha-dr-rehearsal.yml").read_text(encoding="utf-8")
        # venue.py k3s-fetch takes a destination directory and writes <dest>/k3s.
        self.assertIn('--dest "$RUNNER_TEMP/k3s"', wf)
        self.assertNotIn('--dest "$RUNNER_TEMP/k3s/k3s"', wf)
        self.assertIn('test -f "$RUNNER_TEMP/k3s/k3s" && test -x "$RUNNER_TEMP/k3s/k3s"', wf)
        self.assertIn('--k3s-bin "$RUNNER_TEMP/k3s/k3s"', wf)
        # GitHub Actions runs steps with `bash -e`; run.sh exit codes must be captured
        # and report ownership reclaimed both on exit and in `Summarize report`.
        self.assertIn("trap fix_report_owner EXIT", wf)
        self.assertEqual(wf.count('--report-out "$R" || rc=$?'), 2)
        self.assertIn('if [ -r "$R" ] && [ -s "$R" ]; then', wf)
        self.assertEqual(wf.count('sudo -n chown "$(id -u):$(id -g)" "$R"'), 2)


if __name__ == "__main__":
    unittest.main()
