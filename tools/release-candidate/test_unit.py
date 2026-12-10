#!/usr/bin/env python3
"""Unit and negative tests for tools/release-candidate (Policy 18)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOL_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOL_DIR))
import rc  # noqa: E402


def _make_fake_repo(root: Path, *, lto: str = "fat", cgu: int = 1) -> tuple[Path, str]:
    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "Cargo.toml").write_text(
        "[workspace]\n"
        "members = []\n\n"
        "[profile.release]\n"
        'opt-level = "s"\n'
        f'lto = "{lto}"\n'
        f"codegen-units = {cgu}\n"
        'panic = "abort"\n'
        'strip = "symbols"\n',
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }
    subprocess.run(["git", "-C", str(repo), "init", "-b", "t3/wave5-batch"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "Cargo.toml"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True, env=env)
    sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    return repo, sha


def _make_fake_bins(bin_dir: Path, names: list[str] | None = None) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name in names or [b[0] for b in rc.SHIPPED_BINARIES]:
        p = bin_dir / name
        p.write_bytes(f"#!/bin/sh\n# fake {name}\n".encode("utf-8"))
        os.chmod(p, 0o755)
    if names is None:
        rc.make_alias_links(bin_dir)  # historical names -> the multicall `rustkube`


class TestReleaseCandidate(unittest.TestCase):
    def test_schema_json_loads(self) -> None:
        schema = json.loads((TOOL_DIR / "schema.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["$defs"]["manifest"]["properties"]["profile"]["const"], "release")
        self.assertEqual(schema["$defs"]["cargoProfile"]["properties"]["lto"]["const"], "fat")
        self.assertEqual(schema["$defs"]["cargoProfile"]["properties"]["codegen_units"]["const"], 1)

    def test_cut_verify_record_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, sha = _make_fake_repo(root)
            bins = root / "bins"
            _make_fake_bins(bins)
            out_dir = root / "rc-cache"

            rc_code = rc.main([
                "cut",
                "--rc-id", "rc1",
                "--commit", sha,
                "--branch", "t3/wave5-batch",
                "--repo", str(repo),
                "--from-bin-dir", str(bins),
                "--copy-bins",
                "--out-dir", str(out_dir),
            ])
            self.assertEqual(rc_code, 0)

            manifest_path = out_dir / "rc1" / "manifest.json"
            self.assertTrue(manifest_path.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(manifest_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_dir / "rc1").st_mode), 0o700)

            # Verify full set and subset succeed.
            v_all = rc.verify_bin_dir(manifest_path, out_dir / "rc1" / "bin")
            self.assertTrue(v_all["ok"])
            self.assertEqual(v_all["commit"], sha)
            # cut --copy-bins links the historical names next to the multicall exe; every present alias verifies
            self.assertEqual(len(v_all["verified_binaries"]), len(rc.SHIPPED_BINARIES) + len(rc.MULTICALL_ALIASES))
            self.assertEqual(os.readlink(out_dir / "rc1" / "bin" / "rustkube-rt"), "rustkube")
            self.assertEqual(v_all["aliases"]["rustkube-server-single"], "rustkube")

            v_sub = rc.verify_bin_dir(manifest_path, bins, required_binaries=["rustkube-server-single"])
            self.assertEqual(v_sub["verified_binaries"], ["rustkube-server-single"])

            # verify --commit: the manifest must be for the commit under test (policy 19 qualifying runs).
            base = ["verify", "--rc", str(manifest_path), "--bin-dir", str(bins)]
            self.assertEqual(rc.main(base + ["--commit", sha]), 0)
            self.assertEqual(rc.main(base + ["--commit", "f" * 40]), 1)

            # Record PASS and FAIL entries.
            e1 = rc.record_gate_result(
                manifest_path,
                "three-node-ha",
                "PASS",
                "logs/three-node-ha.json",
                verified_binaries=["rustkube-server-single", "rustkube"],
            )
            self.assertTrue(e1["counts_for_gate"])
            e2 = rc.record_gate_result(
                manifest_path,
                "test-crash-powerloss",
                "INCOMPLETE",
                "logs/crash.json",
                counts_for_gate=True,  # forced false on non-PASS
            )
            self.assertFalse(e2["counts_for_gate"])

            lines = (out_dir / "rc1" / "results.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["gate"], "three-node-ha")
            self.assertEqual(json.loads(lines[1])["verdict"], "INCOMPLETE")

    def test_negative_mismatched_digest_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, sha = _make_fake_repo(root)
            bins = root / "bins"
            _make_fake_bins(bins)
            out_dir = root / "rc-cache"
            self.assertEqual(
                rc.main([
                    "cut", "--rc-id", "rc1", "--commit", sha, "--repo", str(repo),
                    "--from-bin-dir", str(bins), "--out-dir", str(out_dir),
                ]),
                0,
            )
            # Tamper with one staged binary.
            (bins / "rustkube-server-single").write_bytes(b"#!/bin/sh\n# tampered\n")
            manifest_path = out_dir / "rc1" / "manifest.json"
            with self.assertRaises(rc.RcError) as ctx:
                rc.verify_bin_dir(manifest_path, bins)
            self.assertIn("digest mismatch", str(ctx.exception))
            self.assertEqual(rc.main(["verify", "--rc", str(manifest_path), "--bin-dir", str(bins)]), 1)

    def test_negative_missing_or_symlink_binary_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo, sha = _make_fake_repo(root)
            bins = root / "bins"
            _make_fake_bins(bins)
            out_dir = root / "rc-cache"
            self.assertEqual(
                rc.main([
                    "cut", "--rc-id", "rc1", "--commit", sha, "--repo", str(repo),
                    "--from-bin-dir", str(bins), "--out-dir", str(out_dir),
                ]),
                0,
            )
            manifest_path = out_dir / "rc1" / "manifest.json"
            (bins / "rustkube").unlink()
            with self.assertRaises(rc.RcError) as ctx:
                rc.verify_bin_dir(manifest_path, bins)
            self.assertIn("missing binary", str(ctx.exception))

            # Symlinked binary must also be refused.
            (bins / "rustkube").symlink_to(bins / "rk-shadow-mirror")
            with self.assertRaises(rc.RcError) as ctx2:
                rc.verify_bin_dir(manifest_path, bins)
            self.assertIn("non-symlink", str(ctx2.exception))

    def test_negative_thin_lto_or_cgu16_or_main_branch_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bins = root / "bins"
            _make_fake_bins(bins)

            # Thin LTO Cargo.toml refused on cut.
            repo_thin, sha_thin = _make_fake_repo(root / "thin", lto="thin", cgu=1)
            self.assertEqual(
                rc.main([
                    "cut", "--rc-id", "rc-thin", "--commit", sha_thin, "--repo", str(repo_thin),
                    "--from-bin-dir", str(bins), "--out-dir", str(root / "out1"),
                ]),
                1,
            )

            # cgu=16 Cargo.toml refused on cut.
            repo_cgu, sha_cgu = _make_fake_repo(root / "cgu", lto="fat", cgu=16)
            self.assertEqual(
                rc.main([
                    "cut", "--rc-id", "rc-cgu", "--commit", sha_cgu, "--repo", str(repo_cgu),
                    "--from-bin-dir", str(bins), "--out-dir", str(root / "out2"),
                ]),
                1,
            )

            # branch=main refused on cut.
            repo_ok, sha_ok = _make_fake_repo(root / "ok", lto="fat", cgu=1)
            self.assertEqual(
                rc.main([
                    "cut", "--rc-id", "rc-main", "--commit", sha_ok, "--branch", "main",
                    "--repo", str(repo_ok), "--from-bin-dir", str(bins), "--out-dir", str(root / "out3"),
                ]),
                1,
            )

            # Tampered manifest claiming profile="gate" refused on verify.
            self.assertEqual(
                rc.main([
                    "cut", "--rc-id", "rc1", "--commit", sha_ok, "--repo", str(repo_ok),
                    "--from-bin-dir", str(bins), "--out-dir", str(root / "out4"),
                ]),
                0,
            )
            mp = root / "out4" / "rc1" / "manifest.json"
            m = json.loads(mp.read_text(encoding="utf-8"))
            m["profile"] = "gate"
            mp.write_text(json.dumps(m), encoding="utf-8")
            with self.assertRaises(rc.RcError) as ctx:
                rc.verify_bin_dir(mp, bins)
            self.assertIn("full 'release' profile", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
