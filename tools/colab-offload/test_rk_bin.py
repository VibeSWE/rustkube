#!/usr/bin/env python3
"""Offline unit tests for tools/colab-offload/rk-bin (temp git repo + temp cache, no network).

Run: python3 -m unittest -v tools/colab-offload/test_rk_bin.py"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
TOOL = HERE / "rk-bin"
ELF = b"\x7fELF" + b"\0" * 60 + b"GLIBC_2.17\0GLIBC_2.34\0GLIBC_2.3.4\0" + b"x" * 4096


class RkBinTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = pathlib.Path(self.tmp.name)
        self.repo, self.cache = base / "repo", base / "cache"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.write("Cargo.toml", "[workspace]\n")
        self.write("Cargo.lock", "version = 4\n")
        self.write("crates/a/src/lib.rs", "pub fn a() {}\n")
        self.write("docs/x.md", "doc\n")
        self.write("README.md", "readme\n")
        self.base = self.commit("base")
        self.bin = base / "rustkube"
        self.bin.write_bytes(ELF)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def git(self, *args: str) -> str:
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@t"}
        return subprocess.run(["git", "-C", str(self.repo), *args], env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def write(self, rel: str, text: str) -> None:
        p = self.repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def commit(self, msg: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def rkbin(self, *args: str) -> subprocess.CompletedProcess:
        env = {"PATH": os.environ["PATH"], "RK_REPO_DIR": str(self.repo), "RK_BIN_CACHE": str(self.cache),
               "HOME": self.tmp.name}
        return subprocess.run([sys.executable, str(TOOL), *args], env=env, capture_output=True, text=True,
                              timeout=60)

    def key(self, rev: str, *extra: str) -> str:
        r = self.rkbin("key", rev, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_key_ignores_commit_identity_and_docs_but_not_build_inputs(self) -> None:
        k = self.key(self.base)
        self.assertEqual(self.key(self.commit("empty squash-like commit")), k)
        self.write("docs/x.md", "changed doc\n")
        self.write("README.md", "changed\n")
        self.assertEqual(self.key(self.commit("docs only")), k)
        self.write("Cargo.lock", "version = 4\n# dep bump\n")
        self.assertNotEqual(self.key(self.commit("lock change")), k)
        self.assertNotEqual(self.key(self.base, "--profile", "release"), k)
        self.assertNotEqual(self.key(self.base, "--rustc", "1.101.0"), k)
        self.assertNotEqual(self.key(self.base, "--venue", "gboat"), k)
        self.assertNotEqual(self.key(self.base, "--env-tag", "RUSTFLAGS=-Ctarget-cpu=native"), k)

    def test_put_then_get_verifies_and_reuses_across_equal_trees(self) -> None:
        self.assertEqual(self.rkbin("get", self.base).returncode, 1, "miss before put")
        r = self.rkbin("put", self.base, "--file", str(self.bin), "--builder", "test")
        self.assertEqual(r.returncode, 0, r.stderr)
        later = self.commit("same tree, new commit")
        g = self.rkbin("get", later)
        self.assertEqual(g.returncode, 0, g.stderr)
        self.assertEqual(pathlib.Path(g.stdout.strip()).read_bytes(), ELF)
        out = pathlib.Path(self.tmp.name) / "copy"
        g = self.rkbin("get", later, "--out", str(out))
        self.assertEqual(g.returncode, 0, g.stderr)
        self.assertEqual(out.read_bytes(), ELF)
        self.assertTrue(os.access(out, os.X_OK))
        meta = next(self.cache.glob("??/*/meta.json")).read_text()
        self.assertIn('"glibc_required": "2.34"', meta)
        self.assertEqual(self.rkbin("put", later, "--file", str(self.bin)).returncode, 0, "idempotent put")

    def test_corrupted_entry_is_refused_and_removed(self) -> None:
        self.assertEqual(self.rkbin("put", self.base, "--file", str(self.bin)).returncode, 0)
        stored = next(self.cache.glob("??/*/rustkube"))
        stored.write_bytes(ELF + b"tampered")
        g = self.rkbin("get", self.base)
        self.assertEqual(g.returncode, 3, g.stdout + g.stderr)
        self.assertIn("sha256 mismatch", g.stderr)
        self.assertFalse(stored.parent.exists(), "corrupt entry deleted")
        self.assertEqual(self.rkbin("get", self.base).returncode, 1, "now a plain miss")

    def test_put_refuses_non_elf_and_unexpected_digest(self) -> None:
        txt = pathlib.Path(self.tmp.name) / "script"
        txt.write_text("#!/bin/sh\n")
        r = self.rkbin("put", self.base, "--file", str(txt))
        self.assertEqual(r.returncode, 2)
        self.assertIn("not an ELF", r.stderr)
        r = self.rkbin("put", self.base, "--file", str(self.bin), "--sha256", "0" * 64)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(list(self.cache.glob("??/*/meta.json")), [], "nothing stored")

    def test_bad_arguments(self) -> None:
        self.assertEqual(self.rkbin("key", self.base, "--rustc", "stable").returncode, 2)
        self.assertEqual(self.rkbin("key", self.base, "--bin", "../x").returncode, 2)
        self.assertEqual(self.rkbin("key", "no-such-rev").returncode, 2)

    def test_gc_evicts_by_age(self) -> None:
        self.assertEqual(self.rkbin("put", self.base, "--file", str(self.bin)).returncode, 0)
        meta = next(self.cache.glob("??/*/meta.json"))
        old = time.time() - 30 * 86400
        os.utime(meta, (old, old))
        self.assertEqual(self.rkbin("gc", "--max-age-days", "14").returncode, 0)
        self.assertEqual(list(self.cache.glob("??/*/meta.json")), [])


if __name__ == "__main__":
    unittest.main()
