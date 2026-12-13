#!/usr/bin/env python3
"""Offline unit tests for tools/colab-offload/rk-colab-job (no network, no Colab account needed).

Run: python3 -m unittest -v tools/colab-offload/test_unit.py
Covers: bash syntax, --help, argument validation, the public-clone-URL requirement, and that every
embedded Python heredoc (runtime watchdog, kernel snippets) compiles, including generated code.
The privacy scan of this directory lives in tools/nightly-conformance/test_unit.py."""

from __future__ import annotations

import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE / "rk-colab-job"


def run(args: list[str], env: dict[str, str] | None = None, cwd: str | None = None) -> subprocess.CompletedProcess:
    e = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    e.update(env or {})
    return subprocess.run(["bash", str(SCRIPT), *args], env=e, cwd=cwd, capture_output=True, timeout=60)


def heredocs(src: str) -> dict[str, str]:
    """Quoted <<'PY' heredocs, keyed by the line that opens them."""
    out, lines, i = {}, src.splitlines(), 0
    while i < len(lines):
        if lines[i].rstrip().endswith("<<'PY'"):
            j = i + 1
            while lines[j] != "PY":
                j += 1
            out[lines[i]] = "\n".join(lines[i + 1:j]) + "\n"
            i = j
        i += 1
    return out


class ColabJobTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.env = {"HOME": self.home, "RK_COLAB_CACHE": os.path.join(self.home, "cache"),
                    "RK_COLAB_ENV_FILE": os.path.join(self.home, "none")}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_syntax(self) -> None:
        r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.stat(SCRIPT).st_mode & stat.S_IXUSR)

    def test_help(self) -> None:
        r = run(["--help"], self.env)
        self.assertEqual(r.returncode, 0, r.stderr)
        for k in (b"RK_COLAB_REPO_URL", b"RK_COLAB_PEERS", b"RK_COLAB_LANE", b"RK_COLAB_RUNTIME_ADDR", b"Orphans"):
            self.assertIn(k, r.stdout)
        self.assertNotIn(b"set -uo pipefail", r.stdout)

    def test_usage_errors(self) -> None:
        self.assertEqual(run([], self.env).returncode, 2)
        self.assertEqual(run(["HEAD"], self.env).returncode, 2)
        r = run(["HEAD", "nonsense"], self.env)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"unknown mode", r.stderr)
        self.assertEqual(run(["HEAD", "crate-test"], self.env).returncode, 2)
        self.assertEqual(run(["HEAD", "release-server", "extra"], self.env).returncode, 2)
        r = run(["HEAD", "crate-test", "rk-wal;rm"], self.env)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"bad crate/flag name", r.stderr)

    def test_missing_colab_cli_is_infra_error(self) -> None:
        r = run(["HEAD", "crate-test", "rk-wal"], self.env)
        self.assertEqual(r.returncode, 3)
        self.assertIn(b"colab CLI not found", r.stderr)

    def _fake_colab(self) -> str:
        bindir = os.path.join(self.home, "bin")
        os.makedirs(bindir)
        p = os.path.join(bindir, "colab")
        with open(p, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(p, 0o755)
        return bindir

    def test_requires_public_https_url(self) -> None:
        bindir = self._fake_colab()
        repo = os.path.join(self.home, "repo")
        subprocess.run(["git", "init", "-q", repo], check=True)
        subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=test" + "@" + "example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "x"], check=True)
        env = {**self.env, "PATH": f"{bindir}:/usr/bin:/bin", "RK_REPO_DIR": repo, "RK_COLAB_NO_GUARD": "1"}
        r = run(["HEAD", "crate-test", "rk-wal"], env)  # no origin remote, no RK_COLAB_REPO_URL
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"set RK_COLAB_REPO_URL", r.stderr)
        r = run(["HEAD", "crate-test", "rk-wal"], {**env, "RK_COLAB_REPO_URL": "file:///tmp/x"})
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"no public https clone URL", r.stderr)

    def test_watchdog_rejects_short_timeout(self) -> None:
        bindir = self._fake_colab()
        env = {**self.env, "PATH": f"{bindir}:/usr/bin:/bin", "RK_COLAB_WATCHDOG_SECS": "5"}
        r = run(["HEAD", "crate-test", "rk-wal"], env)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"RK_COLAB_WATCHDOG_SECS", r.stderr)

    def test_embedded_python_compiles(self) -> None:
        docs = heredocs(SCRIPT.read_text())
        self.assertGreaterEqual(len(docs), 6)
        for opener, body in docs.items():
            compile(body, opener, "exec")
        watchdog = next(b for o, b in docs.items() if "watchdog.py" in o and o.startswith("cat"))
        self.assertNotRegex(watchdog, r"\b(10|172|192)\.\d+\.\d+\.\d+")
        arm_gen = next(b for o, b in docs.items() if '"$STAGE/watchdog.py" "$WD_SECS"' in o)
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as wf:
            wf.write(watchdog)
        try:
            for addr in ("", "runtime-mgmt.invalid:8011"):
                r = subprocess.run([sys.executable, "-I", "-c", arm_gen, wf.name, "900", addr],
                                   capture_output=True, text=True, check=True)
                compile(r.stdout, f"arm.py[{addr}]", "exec")
                if addr:
                    self.assertIn(addr, r.stdout)
                else:
                    self.assertIn("if '' else []", r.stdout)
        finally:
            os.unlink(wf.name)

    def test_release_bin_args(self) -> None:
        for args in (["HEAD", "release-bin"], ["HEAD", "release-bin", "pkg"], ["HEAD", "release-bin", "a", "b", "c"]):
            r = run(args, self.env)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn(b"release-bin needs <package> <bin>", r.stderr)

    def _repo(self, cargo_toml: str = "") -> str:
        repo = os.path.join(self.home, "repo")
        subprocess.run(["git", "init", "-q", repo], check=True)
        if cargo_toml:
            pathlib.Path(repo, "Cargo.toml").write_text(cargo_toml)
            subprocess.run(["git", "-C", repo, "add", "Cargo.toml"], check=True)
        subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=test" + "@" + "example.invalid",
                        "commit", "-q", "--allow-empty", "-m", "x"], check=True)
        return repo

    def _env_with_repo(self, repo: str) -> dict[str, str]:
        return {**self.env, "PATH": f"{self._fake_colab()}:/usr/bin:/bin", "RK_REPO_DIR": repo,
                "RK_COLAB_NO_GUARD": "1", "RK_COLAB_REPO_URL": "https://example.invalid/rustkube"}

    def test_profile_validation(self) -> None:
        env = self._env_with_repo(self._repo("[workspace]\n\n[profile.gate]\ninherits = \"release\"\n"))
        r = run(["HEAD", "release-server"], {**env, "RK_COLAB_PROFILE": "dev"})
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"RK_COLAB_PROFILE must be", r.stderr)
        r = run(["HEAD", "crate-test", "rk-wal"], {**env, "RK_COLAB_PROFILE": "gate"})
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"applies only to release-server/release-bin", r.stderr)
        r = run(["HEAD", "release-bin", "pkg", "bin"], {**env, "RK_COLAB_PROFILE": "nope"})
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"is not defined in Cargo.toml", r.stderr)

    def test_result_cache_hit(self) -> None:
        repo = self._repo()
        env = self._env_with_repo(repo)
        head = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        old = pathlib.Path(env["RK_COLAB_CACHE"], "rkc-20000101-000000-x-aaaaaa")
        old.mkdir(parents=True)
        (old / "result.json").write_text(json.dumps({
            "commit": head, "mode": "crate-test", "args": ["rk-wal"], "status": "passed", "out_dir": str(old),
            "dev_tool": "forge"}))
        r = run(["HEAD", "crate-test", "rk-wal"], env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout.splitlines()[-1])["cached_from"], str(old))

    def test_cache_lookup_python_compiles(self) -> None:
        m = re.search(r"<<'PY2'\n(.*?)\nPY2\n", SCRIPT.read_text(), re.S)
        self.assertIsNotNone(m)
        compile(m.group(1) + "\n", "result-cache", "exec")

    def test_dev_mode_cache_needs_dev_tool(self) -> None:
        # Dev-mode results from before `./dev setup` may have used stable on a Forge commit.
        m = re.search(r"<<'PY2'\n(.*?)\nPY2\n", SCRIPT.read_text(), re.S)
        cache = pathlib.Path(self.home, "c")
        for name, mode, extra in (("rkc-1", "crate-test", {}), ("rkc-2", "release-server", {}),
                                  ("rkc-3", "verify-crate", {"dev_tool": "cargo"})):
            (cache / name).mkdir(parents=True)
            (cache / name / "result.json").write_text(json.dumps(
                {"commit": "c0", "mode": mode, "args": [], "status": "passed", "out_dir": name, **extra}))

        def hit(mode: str) -> str:
            r = subprocess.run([sys.executable, "-I", "-c", m.group(1), str(cache), "c0", mode, "0", "600", "release"],
                               capture_output=True, text=True, check=True)
            return json.loads(r.stdout)["cached_from"] if r.stdout.strip() else ""
        self.assertEqual(hit("crate-test"), "")
        self.assertEqual(hit("release-server"), "rkc-2")
        self.assertEqual(hit("verify-crate"), "rkc-3")

    def _run_dev_mode(self, mode: str, args: list[str], forge: bool, *,
                      standard_junit: bool = False) -> tuple[str, str]:
        """Run the runtime job's dev-tool selection and run_mode in a fake checkout with fake tools."""
        job = re.search(r"<<'JOB'\n(.*?)\nJOB\n", SCRIPT.read_text(), re.S).group(1)
        body = job[job.index("collect_junit() {"):job.index("main() {")]
        tmp = pathlib.Path(self.home)
        repo, bindir, out = tmp / "co", tmp / "fbin", tmp / "out"
        for d in (repo, bindir, out):
            d.mkdir()
        log = tmp / "calls"
        junit = "target/nextest/default" if standard_junit else "target/forge/nextest/default"
        header = "#!/usr/bin/env bash\n#   ./dev setup [--msrv] [--offline]\n" if forge else "#!/usr/bin/env bash\n#   ./dev [cmd]\n"
        (repo / "dev").write_text(header + f"""echo "dev $*" >> {log}
[ "$1" = setup ] && {{ echo noise; echo 'rustc 1.100.1 (fake)'; }}
[ "$1" = nextest ] && mkdir -p {junit} && echo '<testsuites tests="1"/>' > {junit}/junit.xml
true
""")
        (bindir / "cargo").write_text(f"#!/bin/sh\necho \"cargo $*\" >> {log}\n")
        (bindir / "ssh-keygen").write_text("#!/bin/sh\n")
        for f in (repo / "dev", bindir / "cargo", bindir / "ssh-keygen"):
            f.chmod(0o755)
        driver = ("step() { shift; \"$@\"; }\n" + body +
                  'cd "$1"; shift; dev_tool; if [ "${RKJOB_DEV:-}" = forge ]; then dev_setup "$@" || exit 3; fi\n'
                  'run_mode "$@"; echo "rc=$? dev=${RKJOB_DEV:-} rustc=${RKJOB_RUSTC:-}"; ls "$OUT"\n')
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", driver, "job", str(repo), *args],
                           env={"PATH": f"{bindir}:/usr/bin:/bin", "MODE": mode, "OUT": str(out)},
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout, log.read_text()

    def test_dev_modes_use_forge_setup(self) -> None:
        stdout, calls = self._run_dev_mode("crate-test", ["rk-wal"], forge=True)
        self.assertEqual(calls.splitlines(), ["dev setup", "dev nextest run --locked --no-fail-fast -p rk-wal",
                                              "dev test --doc --locked -p rk-wal"])
        self.assertIn("rc=0 dev=forge rustc=rustc 1.100.1 (fake)", stdout)
        self.assertIn("junit.xml", stdout)

    def test_forge_collects_standard_nextest_report(self) -> None:
        stdout, _ = self._run_dev_mode("crate-test", ["rk-wal"], forge=True, standard_junit=True)
        self.assertIn("rc=0 dev=forge", stdout)
        self.assertIn("junit.xml", stdout)

    def test_verify_crate_msrv_setup(self) -> None:
        # verify-crate itself calls ./dev; the fake checkout has no scripts/, so only setup is observed.
        _, calls = self._run_dev_mode("verify-crate", ["rk-wal", "--msrv"], forge=True)
        self.assertEqual(calls.splitlines()[0], "dev setup --msrv")

    def test_historical_commits_keep_cargo(self) -> None:
        stdout, calls = self._run_dev_mode("crate-test", ["rk-wal", "rk-wire"], forge=False)
        self.assertEqual(calls.splitlines(), ["cargo nextest run --locked --no-fail-fast -p rk-wal -p rk-wire",
                                              "cargo test --doc --locked -p rk-wal -p rk-wire"])
        self.assertIn("rc=0 dev=cargo rustc=", stdout)

    def test_no_hardcoded_peers_or_repo(self) -> None:
        src = SCRIPT.read_text()
        self.assertRegex(src, r"(?m)^PEERS=\$\{RK_COLAB_PEERS:-\}$")
        self.assertRegex(src, r"(?m)^REPO_URL=\$\{RK_COLAB_REPO_URL:-\}$")
        self.assertNotRegex(src, re.compile(r"https://github\.com/[A-Za-z0-9-]+/"))


if __name__ == "__main__":
    unittest.main()
