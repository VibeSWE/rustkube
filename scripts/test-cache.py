#!/usr/bin/env python3
"""Remember which crates already passed their tests with exactly these inputs.

scripts/verify-crate.sh calls this; it is not meant to be run by hand.

    test-cache.py check <runner> <pkg>...         print "hit|run <pkg> <key>" lines
    test-cache.py store <runner> <pkg>=<key>...   record passes whose inputs are unchanged

A key covers everything a crate's tests are known to depend on:
  * every tracked or untracked file of the crate, and of the workspace crates it
    needs (their own tests/, benches/ and examples/ excluded);
  * files elsewhere in the repository that those sources name with a ../ path.
    A crate that locates the repository root itself depends on all of it;
  * the workspace manifests, lockfile, toolchain and test runner configuration;
  * the compiler, OS, user and the environment variables the sources mention.

Only passes are stored, and they expire. When in doubt a crate runs: any error here
makes verify-crate.sh test everything.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

MAX_AGE_SECS = 7 * 24 * 3600
ROOT = Path(__file__).resolve().parent.parent
WHOLE_REPO = ""

SHARED_FILES = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "dev",
    "scripts/verify-crate.sh",
    "scripts/test-cache.py",
)
SHARED_DIRS = (".cargo", ".config")
# Not compiled into, or run by, the crates that depend on this one.
OWN_TARGETS = ("tests", "benches", "examples")

UP_PATH = re.compile(r'\.\.[/"{]')
# A path in a string literal ends at a quote, space, escape or format placeholder.
PATH_END = re.compile(r'["\s{}\\]')
LOCATES_SELF = re.compile(r"CARGO_MANIFEST_DIR|show-toplevel|file!\(\)")
WALKS_UP = re.compile(r"\.parent\(\)|\.ancestors\(\)|\.pop\(\)|show-toplevel")
ENV_PREFIX = re.compile(r"(?:RUST|CARGO|FORGE|RK_|DST_|HA_|PROPTEST_|NEXTEST_|CC|CXX|CFLAGS|LD_)")
# Different in every shell or worktree without changing what a test checks.
ENV_IGNORED = {
    "_", "CARGO_TARGET_DIR", "HOME", "HOSTNAME", "LOGNAME", "OLDPWD", "PATH", "PWD",
    "SHELL", "SHLVL", "TERM", "TMPDIR", "USER",
}


ENV_NAMES = sorted(name for name in os.environ if name not in ENV_IGNORED)
QUOTED_ENV_NAME = re.compile('"(%s)"' % "|".join(map(re.escape, ENV_NAMES)))


def up_paths(text):
    """Every distinct path with a ".." in it that the text mentions."""
    found, end = set(), 0
    for match in UP_PATH.finditer(text):
        if match.start() < end:
            continue
        line = text.rfind("\n", 0, match.start()) + 1
        start = match.start() - len(PATH_END.split(text[line : match.start()])[-1])
        stop = PATH_END.search(text, match.start())
        end = stop.start() if stop else len(text)
        found.add(text[start:end])
    return found


def output(*command):
    return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE).stdout


def optional_output(*command):
    try:
        return output(*command)
    except (OSError, subprocess.CalledProcessError):
        return b""


class Workspace:
    def __init__(self, runner):
        listed = output("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        self.files = sorted(set(os.fsdecode(name) for name in listed.split(b"\0") if name))
        self.digests = {}
        self.scans = {}
        self.packages = {}
        metadata = json.loads(
            output("cargo", "metadata", "--no-deps", "--offline", "--locked", "--format-version", "1")
        )
        for package in metadata["packages"]:
            directory = Path(package["manifest_path"]).resolve().parent
            self.packages[package["name"]] = {
                "dir": directory.relative_to(ROOT).as_posix(),
                "deps": [
                    (Path(dep["path"]).resolve(), dep["kind"])
                    for dep in package["dependencies"]
                    if dep.get("path")
                ],
            }
        self.by_dir = {ROOT / package["dir"]: name for name, package in self.packages.items()}
        self.host = self.describe_host(runner)

    @staticmethod
    def describe_host(runner):
        cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
        try:
            cargo_config = (cargo_home / "config.toml").read_bytes()
        except OSError:
            cargo_config = b""
        return [
            runner.encode(),
            platform.platform().encode(),
            str(os.getuid()).encode(),
            output("rustc", "-vV"),
            # ./dev picks among the installed toolchains.
            optional_output("rustup", "toolchain", "list"),
            cargo_config,
        ]

    def digest(self, name):
        if name not in self.digests:
            path = ROOT / name
            try:
                if path.is_symlink():
                    value = "link " + os.readlink(path)
                else:
                    content = hashlib.sha256(path.read_bytes()).hexdigest()
                    value = "%o %s" % (path.stat().st_mode & 0o111, content)
            except (FileNotFoundError, IsADirectoryError):
                value = "missing"
            self.digests[name] = value
        return self.digests[name]

    def under(self, directory):
        if directory == WHOLE_REPO:
            return self.files
        return [name for name in self.files if name == directory or name.startswith(directory + "/")]

    def closure(self, package):
        """Workspace crates compiled into this crate's tests, itself first."""
        order, queue = [package], [package]
        while queue:
            name = queue.pop()
            for path, kind in self.packages[name]["deps"]:
                if kind == "dev" and name != package:
                    continue
                # A path dependency outside the workspace has unknown inputs.
                dependency = self.by_dir[path]
                if dependency not in order:
                    order.append(dependency)
                    queue.append(dependency)
        return order

    def scan(self, name, crate_dir):
        """Return the outside paths and environment names one Rust source mentions."""
        if (name, crate_dir) not in self.scans:
            try:
                text = (ROOT / name).read_text(encoding="utf-8", errors="replace")
            except FileNotFoundError:
                text = ""
            outside = set()
            walks_up = bool(WALKS_UP.search(text))
            for literal in up_paths(text):
                parts = literal.split("/")
                if ".." not in parts:
                    continue
                if not any(part.strip(".") for part in parts[parts.index("..") :]):
                    # Only dots: a walk up the tree, or a path validation test.
                    walks_up = True
                    continue
                # Relative to the source for include_str!, to the crate for tests that
                # open files. Whatever precedes ".." may be a format placeholder.
                for path in {literal.lstrip("/"), "/".join(parts[parts.index("..") :])}:
                    for base in (os.path.dirname(name), crate_dir):
                        target = os.path.normpath(os.path.join(base, path))
                        if not target.startswith(".."):
                            outside.add(target)
            if walks_up and LOCATES_SELF.search(text):
                outside.add(WHOLE_REPO)
            self.scans[name, crate_dir] = (outside, set(QUOTED_ENV_NAME.findall(text)))
        return self.scans[name, crate_dir]

    def key(self, package):
        inputs, names = set(SHARED_FILES), set()
        for directory in SHARED_DIRS:
            inputs.update(self.under(directory))
        pending = []
        for member in self.closure(package):
            crate_dir = self.packages[member]["dir"]
            own = tuple(f"{crate_dir}/{target}/" for target in OWN_TARGETS)
            for name in self.under(crate_dir):
                if member == package or not name.startswith(own):
                    pending.append((name, crate_dir))
        seen = set()
        while pending:
            name, crate_dir = pending.pop()
            if (name, crate_dir) in seen:
                continue
            seen.add((name, crate_dir))
            inputs.add(name)
            if not name.endswith(".rs"):
                continue
            outside, mentioned = self.scan(name, crate_dir)
            names |= mentioned
            for target in outside:
                if target == WHOLE_REPO:
                    inputs.update(self.files)
                else:
                    # Sources pulled in from elsewhere can name further files.
                    pending.extend((found, crate_dir) for found in self.under(target))

        digest = hashlib.sha256()

        def add(value):
            digest.update(b"%d:" % len(value))
            digest.update(value)

        add(package.encode())
        for value in self.host:
            add(value)
        for name in ENV_NAMES:
            if name in names or ENV_PREFIX.match(name):
                add(os.fsencode(name))
                add(os.fsencode(os.environ[name]))
        for name in sorted(inputs):
            add(os.fsencode(name))
            add(self.digest(name).encode())
        return digest.hexdigest()


def cache_dir():
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    if not base.is_absolute():
        base = Path.home() / ".cache"
    return base / "rustkube" / "verify-crate"


def passed_recently(key):
    try:
        age = time.time() - (cache_dir() / key).stat().st_mtime
    except OSError:
        return False
    return 0 <= age < MAX_AGE_SECS


def check(runner, packages):
    workspace = Workspace(runner)
    for package in packages:
        # Cargo also accepts package specs such as name@version: just run those.
        key = workspace.key(package) if package in workspace.packages else "-"
        print("hit" if passed_recently(key) else "run", package, key)


def store(runner, entries):
    workspace = Workspace(runner)
    directory = cache_dir()
    directory.mkdir(parents=True, exist_ok=True)
    for entry in directory.iterdir():
        if not passed_recently(entry.name):
            entry.unlink(missing_ok=True)
    for entry in entries:
        package, _, key = entry.rpartition("=")
        # An edit made while the tests ran was not tested.
        if key != "-" and workspace.key(package) == key:
            (directory / key).write_text(package + "\n")


def main():
    actions = {"check": check, "store": store}
    if len(sys.argv) < 4 or sys.argv[1] not in actions:
        sys.exit(__doc__)
    actions[sys.argv[1]](sys.argv[2], sys.argv[3:])


if __name__ == "__main__":
    main()
