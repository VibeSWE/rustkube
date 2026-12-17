#!/usr/bin/env python3
"""Offline unit tests for tools/colab-offload/rk-colab-job (no network, no Colab account needed).

Run: python3 -m unittest -v tools/colab-offload/test_unit.py
Covers: bash syntax, --help, argument validation, the public-clone-URL requirement, and that every
embedded Python heredoc (runtime watchdog, kernel snippets) compiles, including generated code.
The privacy scan of this directory lives in tools/nightly-conformance/test_unit.py."""

from __future__ import annotations

import ast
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

    def test_cache_requires_explicit_matching_builder(self) -> None:
        repo = self._repo()
        env = self._env_with_repo(repo)
        # Abort before any network call on a cache miss.
        git = pathlib.Path(self.home, "bin", "git")
        git.write_text('#!/bin/sh\n[ "$1" = ls-remote ] && exit 1\nexec /usr/bin/git "$@"\n')
        git.chmod(0o755)
        env["RK_COLAB_LANE"] = "offline-test"  # Unavailable SHA with no local repo must not queue.

        def git_cmd(*args: str) -> str:
            return subprocess.check_output(["git", "-C", repo, "-c", "user.name=t", "-c",
                                            "user.email=test" + "@" + "example.invalid", *args], text=True).strip()

        legacy = git_cmd("rev-parse", "HEAD")
        dev = pathlib.Path(repo, "dev")
        dev.write_text("#!/bin/sh\n#   ./dev setup [--msrv]\n")
        git_cmd("add", "dev")
        git_cmd("commit", "-qm", "inert helper")
        inert = git_cmd("rev-parse", "HEAD")
        dev.chmod(0o755)
        git_cmd("update-index", "--chmod=+x", "dev")
        git_cmd("commit", "-qm", "executable helper")
        helper_only = git_cmd("rev-parse", "HEAD")
        (dev.parent / "scripts").mkdir()
        verify = dev.parent / "scripts" / "verify-crate.sh"
        verify.write_text("cargo nextest run --locked\n")
        git_cmd("add", "scripts")
        git_cmd("commit", "-qm", "Cargo verification")
        legacy_verify = git_cmd("rev-parse", "HEAD")
        verify.write_text("./dev nextest run --locked\n")
        git_cmd("add", "scripts")
        git_cmd("commit", "-qm", "use development tool for verification")
        current = git_cmd("rev-parse", "HEAD")
        verify.rename(verify.with_name("verify-real.sh"))
        verify.symlink_to("verify-real.sh")
        git_cmd("add", "scripts")
        git_cmd("commit", "-qm", "linked verifier")
        linked = git_cmd("rev-parse", "HEAD")
        git_cmd("replace", current, legacy)
        dev.unlink()  # The local checkout must not decide if an implicit run can be reused.
        old = pathlib.Path(env["RK_COLAB_CACHE"], "rkc-20000101-000000-x-aaaaaa")
        old.mkdir(parents=True)
        cargo, forge = {"RUSTKUBE_DEV_TOOL": "cargo"}, {"RUSTKUBE_DEV_TOOL": "forge"}
        # No implicit selection can reuse either kind of result, even with a
        # legacy commit, a missing object, local replacements or a symlink.
        implicit = (
            (legacy, "crate-test"), (inert, "crate-test"), (helper_only, "verify-crate"),
            (legacy_verify, "verify-crate"), (current, "crate-test"), (current, "verify-crate"),
            (linked, "verify-crate"), (current, "workspace-test"), (current, "ci-tier1"),
            ("f" * 40, "crate-test"),
        )
        cases = tuple((h, m, t, False, {}) for h, m in implicit for t in ("cargo", "forge")) + (
            (current, "crate-test", "cargo", True, cargo),
            (current, "crate-test", "forge", False, cargo),
            (current, "crate-test", "forge", True, forge),
            (current, "crate-test", "cargo", False, forge),
            (current, "verify-crate", "cargo", True, cargo),
            (current, "verify-crate", "forge", False, cargo),
            (current, "verify-crate", "forge", True, forge),
            (current, "verify-crate", "cargo", False, forge),
            (current, "verify-crate", "cargo", False, {"CI": "true"}),
            (current, "verify-crate", "forge", False, {**forge, "CI": "true"}),
            (current, "verify-crate", "cargo", False, {**forge, "CI": "true"}),
            (current, "verify-crate", "cargo", True, {**cargo, "CI": "true"}),
            (current, "workspace-test", "forge", False, forge),
            (current, "ci-tier1", "cargo", True, cargo),
            (current, "crate-test", "forge", False, {**forge, "RK_COLAB_NO_CACHE": "1"}),
        )
        for head, mode, tool, hit, opts in cases + tuple(
            (h, m, t, expected, {**o, "RK_REPO_DIR": str(verify.parent)})
            for h, m, t, expected, o in cases
        ):
            with self.subTest(head=head, mode=mode, tool=tool, opts=opts):
                args = ["rk-wal"] if mode in ("crate-test", "verify-crate") else []
                (old / "result.json").write_text(json.dumps({
                    "commit": head, "mode": mode, "args": args, "status": "passed",
                    "out_dir": str(old), "dev_tool": tool}))
                r = run([head, mode, *args], {**env, **opts})
                if hit:
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(json.loads(r.stdout.splitlines()[-1])["cached_from"], str(old))
                else:
                    self.assertNotIn(b"cached_from", r.stdout)
                    self.assertNotEqual(r.returncode, 0)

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
            r = subprocess.run([sys.executable, "-I", "-c", m.group(1), str(cache), "c0", mode, "0", "600", "release", "cargo"],
                               capture_output=True, text=True, check=True)
            return json.loads(r.stdout)["cached_from"] if r.stdout.strip() else ""
        self.assertEqual(hit("crate-test"), "")
        self.assertEqual(hit("release-server"), "")
        self.assertEqual(hit("verify-crate"), "rkc-3")

    def _launcher_env(self, tmp: pathlib.Path, mode: str, requested: str, host_ci: str) -> list[str]:
        """Extract the real env command without starting a Colab runtime."""
        src = SCRIPT.read_text()
        policy = src[src.index("DEV_REQUEST=cargo\n"):src.index("# Only an explicit")]
        opener, body = next((k, v) for k, v in heredocs(src).items() if '"$STAGE/launch.py"' in k)
        script = ('RKJOB_WARM=1 PROFILE=release COMMIT=c0 REPO_URL=url NEED_BUNDLE=0 MAX_SECS=120\n'
                  'EXTRA=(rk-wire)\n' + policy + opener + "\n" + body + "PY\n")
        host = {"PATH": "/usr/bin:/bin", "MODE": mode, "RUSTKUBE_DEV_TOOL": requested, "STAGE": str(tmp)}
        if host_ci:
            host["CI"] = host_ci
        subprocess.run(["bash", "-eu", "-c", script], env=host, capture_output=True, check=True)
        tree = ast.parse((tmp / "launch.py").read_text())
        args = next(ast.literal_eval(call.args[0]) for call in ast.walk(tree) if isinstance(call, ast.Call)
                    and isinstance(call.func, ast.Attribute) and call.func.attr == "Popen")
        self.assertEqual(args[args.index("bash") + 1:][:2], ["/content/rkjob/job.sh", mode])
        return args[args.index("env"):args.index("bash")]

    def _run_dev_mode(self, mode: str, args: list[str], forge: bool, *, standard_junit: bool = False,
                      requested: str = "forge", fail: str = "", real_verify: bool = False,
                      host_ci: str = "", worker_ci: str = "", legacy_verify: bool = False) -> tuple[str, str]:
        """Run the embedded job in a fake warm checkout, including the result serializers."""
        src = SCRIPT.read_text()
        job = re.search(r"<<'JOB'\n(.*?)\nJOB\n", src, re.S).group(1)
        body = job[job.index("clear_outputs() {"):job.index('\nmain "$@"')]
        finish = job[job.index("finish() {"):job.index("trap 'finish 143'")]
        result = src[src.index('  local extra="{}"'):src.index('  exit "$RC"\n}')]
        tmp = pathlib.Path(tempfile.mkdtemp(dir=self.home))
        repo, bindir, out = tmp / "co", tmp / "fbin", tmp / "out"
        for d in (repo, bindir, out):
            d.mkdir()
        log = tmp / "calls"
        junit = "target/nextest/default" if standard_junit else "target/forge/nextest/default"
        for d in ("target/nextest/default", "target/forge/nextest/default"):
            (repo / d).mkdir(parents=True)
            (repo / d / "junit.xml").write_text("stale")
        (repo / "Cargo.toml").write_text('[workspace.package]\nrust-version = "1.85"\n')
        header = "#!/usr/bin/env bash\n#   ./dev setup [--msrv] [--offline]\n" if forge else "#!/usr/bin/env bash\n#   ./dev [cmd]\n"
        (repo / "dev").write_text(header + f"""echo "dev $*" >> {log}
[ "$1" = "$FAIL" ] && exit 42
[ "$1" = setup ] && {{ echo noise; echo 'rustc 1.100.1 (fake)'; }}
[ "$1" = nextest ] && mkdir -p {junit} && echo '<testsuites tests="1"/>' > {junit}/junit.xml
true
""")
        (bindir / "cargo").write_text(f'#!/bin/sh\necho "cargo $*" >> {log}\n[ "$1" != "$FAIL" ]\n')
        (bindir / "rustup").write_text(f'#!/bin/sh\necho "rustup $*" >> {log}\n[ "$1" = toolchain ]\n')
        (bindir / "ssh-keygen").write_text("#!/bin/sh\n")
        (repo / "scripts").mkdir()
        for script in ("ci-tier1", "verify-crate"):
            (repo / "scripts" / (script + ".sh")).write_text(
                f'#!/bin/sh\nrun_step() {{ :; }}\nrun_step test ./dev nextest run --locked\necho "{script} $RUSTKUBE_DEV_TOOL $*" >> {log}\n[ "$FAIL" != {script} ]\n')
        if legacy_verify:
            # A setup-capable ./dev can coexist with an older Cargo-only verifier.
            (repo / "scripts" / "verify-crate.sh").write_text("""#!/bin/sh
set -e
cargo nextest run --locked -p "$1"
cargo test --doc --locked -p "$1"
if [ "$2" = --msrv ]; then rustup run 1.85.0 cargo check --locked -p "$1" --all-targets; fi
""")
            (bindir / "rustup").write_text(f'#!/bin/sh\necho "rustup $*" >> {log}\n')
        if real_verify:
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            for rel in ("dev", "scripts/verify-crate.sh", "Cargo.toml"):
                (repo / rel).write_text((HERE.parents[1] / rel).read_text())
            (bindir / "cargo-nextest").write_text("#!/bin/sh\nexit 99\n")
            (bindir / "cargo").write_text(f"""#!/bin/sh
echo "cargo $*" >> {log}
case "$FAIL:$*" in 'nextest:nextest run '*|'doc:test --doc '*) exit 42 ;; esac
""")
            (bindir / "rustup").write_text(f"""#!/bin/sh
echo "rustup $*" >> {log}
case "$FAIL:$1" in msrv:run) exit 42 ;; esac
""")
        for f in (repo / "dev", *bindir.iterdir(), *(repo / "scripts").iterdir()):
            f.chmod(0o755)
        driver = ("""step() { shift; "$@"; }
setup_tools() { :; }
fetch_src() { clear_outputs; }
kill() { :; }
dmesg() { :; }
rustc() { echo 'fake stable'; }
MEMPID=0 T0=$(date +%s) COMMIT=c0 RKJOB_WARM=1
: > "$OUT/steps.tsv"; : > "$OUT/mem.csv"
""" + finish + body + """
cd "$1"; shift; main "$@"; rc=$?
echo "rc=$rc dev=${RKJOB_DEV:-} rustc=${RKJOB_RUSTC:-}"
echo "job-ci=${CI:-unset}"
(finish "$rc")
record() {
  local JOB_ID=id STATUS=passed START=$T0 units=null SHAPE=x NEED_BUNDLE=0
  local PHASE=run QUEUED_SECS=0 SID=x COLD=0 PROFILE=release
  local EXTRA=("$@")
""" + result + '\n}\nrecord "$@"; ls "$OUT"\n')
        prefix = self._launcher_env(tmp, mode, requested, host_ci)
        worker = {"PATH": f"{bindir}:/usr/bin:/bin", "MODE": mode, "OUT": str(out), "J": str(tmp),
                  "HOME": str(tmp), "FAIL": fail, "RUSTKUBE_DEV_TOOL": "incorrect-inherited-value"}
        if worker_ci:
            worker["CI"] = worker_ci
        r = subprocess.run([*prefix, "bash", "-uo", "pipefail", "-c", driver, "job", str(repo), *args],
                           env=worker, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        scoped = mode in ("crate-test", "verify-crate")
        local = host_ci in ("", "0", "false")
        tool = "forge" if scoped and local and forge and requested == "forge" and not legacy_verify else "cargo"
        for filename in ("summary.json", "result.json"):
            data = json.loads((out / filename).read_text())
            self.assertEqual(data["dev_tool"], tool)
            self.assertEqual(data["rc"] != 0, bool(fail))
        self.assertFalse(any(f.read_text() == "stale" for f in repo.rglob("junit.xml")))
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
        _, calls = self._run_dev_mode("verify-crate", ["rk-wal", "--msrv"], forge=True)
        self.assertEqual(calls.splitlines(), ["dev setup --msrv", "verify-crate forge rk-wal --msrv"])
        _, calls = self._run_dev_mode("verify-crate", ["rk-wal", "--msrv"], forge=True, requested="cargo")
        self.assertIn("rustup toolchain install 1.85.0 --profile minimal --no-self-update", calls)
        self.assertIn("verify-crate cargo rk-wal --msrv", calls)
        self.assertNotIn("dev setup", calls)

    def test_gate_modes_record_cargo(self) -> None:
        for mode in ("workspace-test", "ci-tier1"):
            stdout, calls = self._run_dev_mode(mode, [], forge=True)
            self.assertIn("rc=0 dev=cargo", stdout)
            self.assertNotIn("dev setup", calls)
            self.assertIn("cargo", calls)

    def test_actual_verifier_receives_cargo_control(self) -> None:
        version = re.search(r'^rust-version = "([^"]+)"', (HERE.parents[1] / "Cargo.toml").read_text(), re.M)[1]
        msrv = version + ".0" if version.count(".") == 1 else version
        commands = [
            "cargo fmt -p rk-wire -- --check",
            "cargo run --locked --package xtask -- ci-fast --ledger conformance/ledger.toml",
            "cargo clippy --locked -p rk-wire --no-deps --all-targets -- -D warnings",
            "cargo nextest run --locked -p rk-wire",
            "cargo test --doc --locked -p rk-wire",
            f"rustup run {msrv} cargo check --locked -p rk-wire --all-targets",
        ]
        for failure, count in (("", 6), ("nextest", 4), ("doc", 5), ("msrv", 6)):
            with self.subTest(failure=failure):
                stdout, calls = self._run_dev_mode("verify-crate", ["rk-wire", "--msrv"], forge=True,
                                                   requested="cargo", fail=failure, real_verify=True)
                actual = [line for line in calls.splitlines() if line.startswith(("cargo ", "rustup run "))]
                # Phase 1 runs rustfmt and xtask ci-fast concurrently; remaining steps are sequential.
                self.assertEqual(set(actual[:2]), set(commands[:2]))
                self.assertEqual(actual[2:], commands[2:count])
                self.assertIn("test builder dev_tool=cargo", stdout)
                if failure:
                    self.assertNotIn("ALL CHECKS PASSED", stdout)
                else:
                    self.assertRegex(stdout, r"(?m)ALL CHECKS PASSED .*dev_tool=cargo$")

    def test_failed_setup_or_tests_cannot_pass(self) -> None:
        for fail in ("setup", "nextest", "test", "verify-crate"):
            mode = "verify-crate" if fail == "verify-crate" else "crate-test"
            stdout, calls = self._run_dev_mode(mode, ["rk-wal"], forge=True, fail=fail)
            self.assertIn("rc=3 dev=forge" if fail == "setup" else "rc=1 dev=forge", stdout)
            if fail == "setup":
                self.assertEqual(calls, "dev setup\n")

    def test_worker_cannot_override_host_ci(self) -> None:
        for mode in ("crate-test", "verify-crate"):
            for host in ("", "true"):
                for worker in ("", "true"):
                    with self.subTest(mode=mode, host=host, worker=worker):
                        stdout, calls = self._run_dev_mode(mode, ["rk-wire"], forge=True,
                                                           host_ci=host, worker_ci=worker)
                        self.assertIn("job-ci=" + (host or "unset"), stdout)
                        self.assertEqual("dev setup" in calls, not host)

    def test_legacy_verifier_stays_on_cargo_with_setup_capable_dev(self) -> None:
        stdout, calls = self._run_dev_mode("verify-crate", ["rk-wire", "--msrv"], forge=True,
                                           requested="forge", legacy_verify=True)
        self.assertIn("rc=0 dev=cargo", stdout)
        self.assertNotIn("dev setup", calls)
        self.assertIn("cargo nextest run --locked -p rk-wire", calls)
        self.assertIn("cargo test --doc --locked -p rk-wire", calls)
        self.assertIn("rustup run 1.85.0 cargo check --locked -p rk-wire --all-targets", calls)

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
