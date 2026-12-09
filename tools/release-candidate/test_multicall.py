#!/usr/bin/env python3
"""Single-executable RC verification (UX stack part 1): historical names are argv[0] aliases of `rustkube`.
unittest asserts only (holds under -O/-OO)."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

RC_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(RC_DIR))
import rc as rc_mod  # noqa: E402
from test_hooks import _make_rc_fixture  # noqa: E402


class TestMulticall(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.rc, self.bins = _make_rc_fixture(self.root)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_shipped_set_is_one_exe_plus_mirror(self) -> None:
        self.assertEqual([b[0] for b in rc_mod.SHIPPED_BINARIES], ["rustkube", "rk-shadow-mirror"])

    def test_alias_symlink_verifies_against_the_one_digest(self) -> None:
        v = rc_mod.verify_bin_dir(self.rc, self.bins, ["rustkube-server-single", "rustkube-rt"])
        m = json.loads(self.rc.read_text())
        self.assertEqual(v["binaries"]["rustkube-rt"]["sha256"], m["binaries"]["rustkube"]["sha256"])
        self.assertEqual(v["aliases"], {"rustkube-server-single": "rustkube", "rustkube-rt": "rustkube"})

    def test_byte_identical_copy_under_alias_verifies(self) -> None:
        (self.bins / "rustkube-anchor").unlink()
        shutil.copy2(self.bins / "rustkube", self.bins / "rustkube-anchor")
        self.assertEqual(rc_mod.verify_bin_dir(self.rc, self.bins, ["rustkube-anchor"])["verified_binaries"],
                         ["rustkube-anchor"])

    def test_negative_alias_symlink_elsewhere_refused(self) -> None:
        (self.bins / "rustkube-launch").unlink()
        (self.bins / "rustkube-launch").symlink_to(self.bins / "rk-shadow-mirror")
        with self.assertRaisesRegex(rc_mod.RcError, "must be a symlink to exactly 'rustkube'"):
            rc_mod.verify_bin_dir(self.rc, self.bins, ["rustkube-launch"])

    def test_negative_tampered_alias_file_refused_even_without_explicit_names(self) -> None:
        (self.bins / "rustkube-rt").unlink()
        (self.bins / "rustkube-rt").write_bytes(b"#!/bin/sh\necho evil\n")
        os.chmod(self.bins / "rustkube-rt", 0o755)
        with self.assertRaisesRegex(rc_mod.RcError, "digest mismatch for rustkube-rt"):
            rc_mod.verify_bin_dir(self.rc, self.bins)

    def test_negative_alias_without_manifest_declaration_refused(self) -> None:
        m = json.loads(self.rc.read_text())
        del m["multicall_aliases"]
        self.rc.write_text(json.dumps(m))
        with self.assertRaisesRegex(rc_mod.RcError, "not listed in RC manifest"):
            rc_mod.verify_bin_dir(self.rc, self.bins, ["rustkube-server-single"])

    def test_negative_invalid_alias_declarations_refused(self) -> None:
        for bad in (["rustkube-evil"], [], ["rustkube-rt", "rustkube-rt"], "rustkube-rt"):
            m = json.loads(self.rc.read_text())
            m["multicall_aliases"] = bad
            with self.subTest(bad=bad), self.assertRaisesRegex(rc_mod.RcError, "invalid multicall_aliases"):
                rc_mod.validate_manifest(m)
        m = json.loads(self.rc.read_text())
        m["binaries"]["rustkube-rt"] = dict(m["binaries"]["rustkube"])
        with self.assertRaisesRegex(rc_mod.RcError, "must not also be pinned"):
            rc_mod.validate_manifest(m)

    def test_stage_copies_pinned_files_and_links_aliases(self) -> None:
        out = self.root / "gate-bin"
        rc_dir_bin = self.rc.parent / "bin"
        shutil.copytree(self.bins, rc_dir_bin, symlinks=True)
        res = rc_mod.stage_bins(self.rc, out)
        self.assertEqual(sorted(res["verified_binaries"]),
                         sorted(["rustkube", "rk-shadow-mirror", *rc_mod.MULTICALL_ALIASES]))
        self.assertEqual(os.readlink(out / "rustkube-server-single"), "rustkube")
        self.assertFalse((out / "rustkube").is_symlink())


if __name__ == "__main__":
    unittest.main()
