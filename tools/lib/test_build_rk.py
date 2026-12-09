#!/usr/bin/env python3
"""Unit tests for tools/lib/build_rk.py + build-rk.sh (no cargo: a fake `cargo` on PATH).

    python3 -m unittest -v tools/lib/test_build_rk.py
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SH = HERE / "build-rk.sh"

_spec = importlib.util.spec_from_file_location("build_rk", HERE / "build_rk.py")
br = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(br)

# Fake cargo: logs argv, "builds" <target>/<profile dir>/rustkube and reports it as
# cargo's --message-format=json does. FAKE_CARGO_RC != 0 fails the build; FAKE_CARGO_NO_EXE
# omits the artifact message.
FAKE_CARGO = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json, os, sys
    args = sys.argv[1:]
    with open(os.environ["FAKE_CARGO_LOG"], "a") as fh:
        fh.write(json.dumps({"argv": args, "cwd": os.getcwd()}) + "\\n")
    rc = int(os.environ.get("FAKE_CARGO_RC", "0"))
    if rc:
        if os.environ.get("FAKE_CARGO_DIAG"):
            print("error: boom", file=sys.stderr)
        sys.exit(rc)
    if "--profile" in args:
        sub = args[args.index("--profile") + 1]
    elif "--release" in args:
        sub = "release"
    else:
        sub = "debug"
    target = os.environ.get("CARGO_TARGET_DIR") or os.path.join(os.getcwd(), "target")
    out = os.path.join(target, sub)
    os.makedirs(out, exist_ok=True)
    exe = os.path.join(out, "rustkube")
    with open(exe, "w") as fh:
        fh.write("#!/bin/sh\\necho rustkube-fake\\n")
    os.chmod(exe, 0o755)
    if os.environ.get("FAKE_CARGO_DIAG"):
        print("warning: rendered diagnostics go to stderr", file=sys.stderr)
    print(json.dumps({"reason": "compiler-artifact", "target": {"name": "rk-wire", "kind": ["lib"]},
                      "executable": None}))
    if not os.environ.get("FAKE_CARGO_NO_EXE"):
        print(json.dumps({"reason": "compiler-artifact", "target": {"name": "rustkube", "kind": ["bin"]},
                          "executable": exe}))
    print(json.dumps({"reason": "build-finished", "success": True}))
    """
)


class FakeCargo:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="build-rk-test-")
        self.root = Path(self.tmp.name)
        self.bin = self.root / "fakebin"
        self.bin.mkdir()
        (self.bin / "cargo").write_text(FAKE_CARGO)
        (self.bin / "cargo").chmod(0o755)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.log = self.root / "cargo.log"

    def env(self, **extra: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in ("RK_BUILD_PROFILE", "CARGO_TARGET_DIR")}
        env["PATH"] = f"{self.bin}{os.pathsep}{env.get('PATH', '')}"
        env["FAKE_CARGO_LOG"] = str(self.log)
        env.update(extra)
        return env

    def calls(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(ln) for ln in self.log.read_text().splitlines()]

    def close(self) -> None:
        self.tmp.cleanup()


class ProfileTests(unittest.TestCase):
    def test_default_used_when_env_unset_or_blank(self) -> None:
        self.assertEqual(br.resolve_profile("gate", {}), "gate")
        self.assertEqual(br.resolve_profile("release", {"RK_BUILD_PROFILE": "  "}), "release")

    def test_env_overrides_default(self) -> None:
        self.assertEqual(br.resolve_profile("gate", {"RK_BUILD_PROFILE": "release"}), "release")
        self.assertEqual(br.resolve_profile("release", {"RK_BUILD_PROFILE": "gate"}), "gate")
        self.assertEqual(br.resolve_profile("gate", {"RK_BUILD_PROFILE": "debug"}), "dev")

    def test_unknown_profiles_rejected(self) -> None:
        for bad in ("bench", "test", "Release", "gate2"):
            with self.assertRaisesRegex(br.BuildError, "RK_BUILD_PROFILE"):
                br.resolve_profile("gate", {"RK_BUILD_PROFILE": bad})
        with self.assertRaisesRegex(br.BuildError, "--default-profile"):
            br.resolve_profile("fast", {})

    def test_cargo_argv_is_the_one_multicall_build(self) -> None:
        base = ["cargo", "build", "--locked", "-p", "rustkube", "--bin", "rustkube"]
        fmt = ["--message-format=json-render-diagnostics"]
        self.assertEqual(br.cargo_argv("gate"), base + ["--profile", "gate"] + fmt)
        self.assertEqual(br.cargo_argv("release"), base + ["--release"] + fmt)
        self.assertEqual(br.cargo_argv("dev"), base + fmt)
        for p in ("gate", "release", "dev"):
            argv = br.cargo_argv(p)
            self.assertNotIn("--bins", argv)
            self.assertFalse(any(a.startswith("rustkube-") for a in argv), argv)

    def test_aliases_match_release_candidate_stage_layout(self) -> None:
        sys.path.insert(0, str(REPO / "tools" / "release-candidate"))
        try:
            import rc  # noqa: PLC0415 - read-only: the rc stage layout is the contract
        finally:
            sys.path.pop(0)
        self.assertEqual(tuple(rc.MULTICALL_ALIASES), br.ALIASES)
        self.assertEqual(rc.MULTICALL_EXE, br.EXE)

    def test_gate_profile_exists_in_cargo_toml(self) -> None:
        text = (REPO / "Cargo.toml").read_text()
        self.assertIn("[profile.gate]", text)
        self.assertIn("[profile.release]", text)


class MessageTests(unittest.TestCase):
    def test_picks_the_rustkube_bin_artifact(self) -> None:
        lines = [
            "not json",
            "{broken",
            json.dumps({"reason": "compiler-artifact", "target": {"name": "rustkube", "kind": ["lib"]},
                        "executable": "/x/lib"}),
            json.dumps({"reason": "compiler-artifact", "target": {"name": "rustkube-server-single", "kind": ["bin"]},
                        "executable": "/x/rustkube-server-single"}),
            json.dumps({"reason": "compiler-artifact", "target": {"name": "rustkube", "kind": ["bin"]},
                        "executable": "/t/gate/rustkube"}),
        ]
        self.assertEqual(br.executable_from_messages(lines), Path("/t/gate/rustkube"))

    def test_missing_artifact_fails_closed(self) -> None:
        with self.assertRaisesRegex(br.BuildError, "did not report"):
            br.executable_from_messages([json.dumps({"reason": "build-finished"})])


class AliasLinkTests(unittest.TestCase):
    def test_links_replace_stale_entries_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            bd = Path(d)
            (bd / "rustkube").write_text("exe")
            (bd / "rustkube-server-single").write_text("stale per-role binary")
            os.symlink("elsewhere", bd / "rustkube-rt")
            os.symlink("rustkube", bd / "rustkube-anchor")
            made = br.make_alias_links(bd)
            self.assertEqual(made, list(br.ALIASES))
            for a in br.ALIASES:
                self.assertTrue((bd / a).is_symlink(), a)
                self.assertEqual(os.readlink(bd / a), "rustkube", a)
            self.assertEqual(sorted(p.name for p in bd.iterdir()), sorted(("rustkube", *br.ALIASES)))
            # Idempotent.
            self.assertEqual(br.make_alias_links(bd), list(br.ALIASES))

    def test_missing_exe_fails(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(br.BuildError, "missing"):
                br.make_alias_links(Path(d))


class BuildTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fc = FakeCargo()

    def tearDown(self) -> None:
        self.fc.close()

    def _build(self, default: str, **env: str) -> Path:
        return br.build(default, self.fc.repo, env=self.fc.env(**env), log=io.StringIO())

    def test_gate_default_builds_into_target_gate(self) -> None:
        bd = self._build("gate")
        self.assertEqual(bd, self.fc.repo / "target" / "gate")
        (call,) = self.fc.calls()
        self.assertEqual(call["argv"], br.cargo_argv("gate")[1:])
        self.assertEqual(Path(call["cwd"]), self.fc.repo.resolve())
        for a in br.ALIASES:
            self.assertEqual(os.readlink(bd / a), "rustkube")
            self.assertEqual(subprocess.run([str(bd / a)], capture_output=True, text=True).stdout.strip(),
                             "rustkube-fake")

    def test_release_default_and_env_override(self) -> None:
        self.assertEqual(self._build("release"), self.fc.repo / "target" / "release")
        self.assertEqual(self._build("release", RK_BUILD_PROFILE="gate"), self.fc.repo / "target" / "gate")
        self.assertEqual(self._build("gate", RK_BUILD_PROFILE="release"), self.fc.repo / "target" / "release")
        self.assertEqual([c["argv"][-2] for c in self.fc.calls()], ["--release", "gate", "--release"])

    def test_cargo_target_dir_is_honoured(self) -> None:
        tdir = self.fc.root / "elsewhere"
        self.assertEqual(self._build("gate", CARGO_TARGET_DIR=str(tdir)), tdir / "gate")

    def test_cargo_failure_and_missing_artifact(self) -> None:
        with self.assertRaisesRegex(br.BuildError, "exited 101"):
            self._build("gate", FAKE_CARGO_RC="101")
        with self.assertRaisesRegex(br.BuildError, "did not report"):
            self._build("gate", FAKE_CARGO_NO_EXE="1")


class ShellEntryPointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fc = FakeCargo()

    def tearDown(self) -> None:
        self.fc.close()

    def _run(self, *args: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run([str(SH), *args], env=self.fc.env(**env), capture_output=True, text=True)

    def test_stdout_is_only_the_bin_dir(self) -> None:
        r = self._run("--default-profile", "gate", "--repo-root", str(self.fc.repo), FAKE_CARGO_DIAG="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), [str(self.fc.repo.resolve() / "target" / "gate")])
        self.assertIn("==> [build-rk] profile=gate", r.stderr)
        self.assertIn("rendered diagnostics", r.stderr)

    def test_env_override_and_errors(self) -> None:
        r = self._run("--default-profile", "gate", "--repo-root", str(self.fc.repo), RK_BUILD_PROFILE="release")
        self.assertEqual(r.stdout.strip(), str(self.fc.repo.resolve() / "target" / "release"))
        r = self._run("--default-profile", "gate", "--repo-root", str(self.fc.repo), RK_BUILD_PROFILE="bench")
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("unsupported RK_BUILD_PROFILE", r.stderr)
        r = self._run("--repo-root", str(self.fc.repo))
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.fc.calls()[-1]["argv"][-2], "--release")  # the bench run never reached cargo
        r = self._run("--default-profile", "gate", "--repo-root", str(self.fc.repo), FAKE_CARGO_RC="3")
        self.assertEqual((r.returncode, r.stdout), (1, ""))

    def test_bash_caller_pattern_fails_closed(self) -> None:
        # `bin_dir=$(build-rk.sh ...)` under `set -e` must abort the caller on a failed build.
        script = f'set -euo pipefail; bin_dir=$("{SH}" --default-profile gate --repo-root "$1"); echo "reached $bin_dir"'
        r = subprocess.run(["bash", "-c", script, "x", str(self.fc.repo)], env=self.fc.env(FAKE_CARGO_RC="1"),
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("reached", r.stdout)


if __name__ == "__main__":
    unittest.main()
