#!/usr/bin/env python3
"""Build the ONE shipped executable for a test harness and lay out its historical names.

    tools/lib/build_rk.py --default-profile gate|release [--repo-root DIR]
    tools/lib/build-rk.sh  (same arguments; thin shell entry point)

Runs exactly ``cargo build --locked -p rustkube --bin rustkube <profile flags>``
(one link, never the per-role alias ``[[bin]]`` targets), then, in the directory
cargo put ``rustkube`` in, points each historical name (``rustkube-server-single``,
``rustkube-anchor``, ``rustkube-rt``, ``rustkube-launch``) at it as a relative
``<alias> -> rustkube`` symlink -- the layout ``tools/release-candidate/rc.py``
stages (``make_alias_links``). The absolute bin dir is the ONLY line on stdout;
progress and cargo diagnostics go to stderr, so ``bin_dir=$(build-rk.sh ...)``
works.

Profile policy (user decision 2026-12-08): fast builds for testing, optimized
builds for release and measurement.

* ``gate`` (``[profile.gate]``: thin LTO, 16 codegen units; artifacts in
  ``target/gate/``) -- every NON-qualifying build: merge-queue checks, venue and
  smoke tests, join tests, non-counting conformance (``--focus`` rehearsals,
  debugging) and the per-tool gate harnesses. Those callers pass
  ``--default-profile gate``.
* ``release`` (full fat LTO; ``target/release/``) -- ONLY qualifying or measured
  builds: rc cuts, soaks, conformance-70/100, cutover rehearsal and cutover,
  benchmarks, PSS / binary-size measurements. Those callers pass
  ``--default-profile release``.
* ``dev`` (alias ``debug``; ``target/debug/``) -- local debugging only.

``RK_BUILD_PROFILE`` (one of the above) overrides the caller's default.

Building on Colab instead: non-qualifying callers use
``RK_COLAB_PROFILE=gate rk-colab-job <rev> release-server`` (or ``release-bin``);
the release-* modes keep their full-``release`` default for qualifying builds.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import IO, Iterable, Mapping

#: The multicall executable (`crates/rustkube`, `[[bin]] rustkube`).
EXE = "rustkube"
#: argv[0] role aliases of `EXE` (rustkube::multicall::Role); kept equal to
#: tools/release-candidate/rc.py `MULTICALL_ALIASES` (test_build_rk.py checks it).
ALIASES: tuple[str, ...] = ("rustkube-server-single", "rustkube-anchor", "rustkube-rt", "rustkube-launch")
#: Profile name -> cargo profile flags.
PROFILE_FLAGS: dict[str, tuple[str, ...]] = {
    "gate": ("--profile", "gate"),
    "release": ("--release",),
    "dev": (),
}
PROFILE_ALIASES = {"debug": "dev"}
ENV_PROFILE = "RK_BUILD_PROFILE"
REPO_ROOT = Path(__file__).resolve().parents[2]


class BuildError(Exception):
    pass


def normalize_profile(name: str, *, source: str) -> str:
    p = PROFILE_ALIASES.get(name.strip(), name.strip())
    if p not in PROFILE_FLAGS:
        raise BuildError(f"unsupported {source}={name!r} (expected one of: gate, release, dev)")
    return p


def resolve_profile(default: str, env: Mapping[str, str] | None = None) -> str:
    """`RK_BUILD_PROFILE` if set (non-empty), else the caller's `default`."""
    env = os.environ if env is None else env
    override = env.get(ENV_PROFILE, "")
    if override.strip():
        return normalize_profile(override, source=ENV_PROFILE)
    return normalize_profile(default, source="--default-profile")


def cargo_argv(profile: str) -> list[str]:
    """The one build this helper ever runs."""
    return [
        "cargo", "build", "--locked", "-p", EXE, "--bin", EXE,
        *PROFILE_FLAGS[normalize_profile(profile, source="profile")],
        "--message-format=json-render-diagnostics",
    ]


def executable_from_messages(lines: Iterable[str]) -> Path:
    """The `rustkube` bin executable cargo reported (honours CARGO_TARGET_DIR,
    `build.target-dir` and `--target` triples without re-deriving them)."""
    exe = ""
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        tgt = msg.get("target") or {}
        if (msg.get("reason") == "compiler-artifact" and tgt.get("name") == EXE
                and "bin" in (tgt.get("kind") or []) and msg.get("executable")):
            exe = msg["executable"]
    if not exe:
        raise BuildError(f"cargo did not report the {EXE} bin executable")
    return Path(exe)


def make_alias_links(bin_dir: Path) -> list[str]:
    """Point every historical name in `bin_dir` at `rustkube` (relative link).

    Each entry is swapped in with an atomic rename, so a concurrent reader never
    sees the name missing, and a stale real binary left by an older per-role
    build (`cargo build -p rustkube-server-single`) can never be run by mistake.
    """
    bin_dir = Path(bin_dir)
    if not (bin_dir / EXE).is_file():
        raise BuildError(f"{bin_dir / EXE} is missing")
    made = []
    for alias in ALIASES:
        p = bin_dir / alias
        if p.is_symlink() and os.readlink(p) == EXE:
            made.append(alias)
            continue
        tmp = bin_dir / f".{alias}.build-rk.{os.getpid()}"
        if tmp.is_symlink() or tmp.exists():
            tmp.unlink()
        os.symlink(EXE, tmp)
        os.replace(tmp, p)
        made.append(alias)
    return made


def build(
    default_profile: str,
    repo_root: Path | None = None,
    env: Mapping[str, str] | None = None,
    log: IO[str] | None = None,
) -> Path:
    """Build `rustkube` with the resolved profile, lay out the aliases, return the bin dir."""
    log = sys.stderr if log is None else log
    profile = resolve_profile(default_profile, env)
    root = Path(repo_root or REPO_ROOT).resolve()
    argv = cargo_argv(profile)
    print(f"==> [build-rk] profile={profile}: {' '.join(argv)}", file=log, flush=True)
    proc = subprocess.run(argv, cwd=root, env=None if env is None else dict(env),
                          stdout=subprocess.PIPE, text=True, check=False)
    if proc.returncode != 0:
        raise BuildError(f"cargo build exited {proc.returncode}")
    exe = executable_from_messages(proc.stdout.splitlines())
    if not exe.is_absolute():
        exe = root / exe
    bin_dir = exe.parent
    make_alias_links(bin_dir)
    return bin_dir


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="build-rk",
        description="Build `rustkube` (one link) and symlink its historical names; prints the bin dir. "
                    f"{ENV_PROFILE} overrides --default-profile.")
    ap.add_argument("--default-profile", required=True,
                    help="profile when RK_BUILD_PROFILE is unset: gate (non-qualifying) or release "
                         "(rc/soak/conformance-70/100/cutover/bench/PSS); dev|debug for local debugging")
    ap.add_argument("--repo-root", type=Path, default=None, help="workspace root (default: this checkout)")
    args = ap.parse_args(argv)
    try:
        bin_dir = build(args.default_profile, args.repo_root)
    except BuildError as exc:
        print(f"ERROR: [build-rk] {exc}", file=sys.stderr)
        return 1
    print(bin_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
