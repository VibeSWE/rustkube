#!/usr/bin/env python3
"""Lists the root-gated `#[test]`s of one crate (F-290).

A test is root-gated when its body checks for root (`geteuid().is_root()`)
or reads `RK_REQUIRE_PRIVILEGED`, directly or through a helper function
whose body does both (e.g. `fn privileged(test: &str) -> bool`). The root
CI job runs exactly these tests as root with `RK_REQUIRE_PRIVILEGED=1` and
asserts that every listed test ran and passed, so a test that silently
skips (or stops existing) fails the job instead of hiding.

Usage: root-gated-tests.py <crate-dir> [<file-substring> ...]
  Prints one test function name per line (sorted, unique). With file
  substrings, only source files whose path contains one of them are read.
  `--nextest-filter` as the first argument prints a nextest filter
  expression matching exactly those names instead.

Usage: root-gated-tests.py --dep-dirs <package> [<package> ...]
  Prints the directory (with a trailing `/`) of each workspace crate under
  `crates/` that the given packages depend on, transitively through path or
  workspace dependencies of any kind, themselves included. The root job
  skips a wave5 push that changes none of them.
"""

import os
import re
import sys

GATE = re.compile(r"geteuid\(\)\s*\.is_root\(\)|RK_REQUIRE_PRIVILEGED")
TEST_ATTR = re.compile(r"#\[(?:tokio::)?test\b")
FN = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]")


def body_end(src: str, start: int) -> int:
    """Index just past the brace block that opens at or after `start`."""
    i = src.find("{", start)
    if i < 0:
        return len(src)
    depth = 0
    in_str = False
    j = i
    while j < len(src):
        c = src[j]
        if in_str:
            if c == "\\":
                j += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "/" and src.startswith("//", j):
            nl = src.find("\n", j)
            j = len(src) if nl < 0 else nl
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return len(src)


def functions(src: str):
    """(name, is_test, body) of every fn in `src`."""
    out = []
    for m in FN.finditer(src):
        head = src[max(0, m.start() - 400) : m.start()]
        # The attribute block directly above this fn (no other fn between).
        last_fn = head.rfind("fn ")
        attrs = head[last_fn + 1 :] if last_fn >= 0 else head
        is_test = bool(TEST_ATTR.search(attrs)) and "#[ignore" not in attrs
        end = body_end(src, m.end())
        out.append((m.group(1), is_test, src[m.end() : end]))
    return out


def dep_dirs(roots: list[str]) -> list[str]:
    import pathlib
    import tomllib

    def local(table: dict) -> set[str]:
        return {
            v.get("package", k)
            for k, v in table.items()
            if isinstance(v, dict) and ("path" in v or v.get("workspace"))
        }

    crates = {}
    for manifest in pathlib.Path("crates").glob("*/Cargo.toml"):
        t = tomllib.loads(manifest.read_text())
        name = t.get("package", {}).get("name")
        if not name:
            continue
        tables = [t] + list(t.get("target", {}).values())
        deps = set()
        for tbl in tables:
            for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps |= local(tbl.get(sec, {}))
        crates[name] = (str(manifest.parent) + "/", deps)
    seen: set[str] = set()
    todo = list(roots)
    while todo:
        n = todo.pop()
        if n in seen or n not in crates:
            continue
        seen.add(n)
        todo.extend(crates[n][1])
    missing = [r for r in roots if r not in crates]
    if missing:
        raise SystemExit(f"unknown package(s): {missing}")
    return sorted(crates[n][0] for n in seen)


def main() -> int:
    args = sys.argv[1:]
    if args and args[0] == "--dep-dirs":
        print("\n".join(dep_dirs(args[1:])))
        return 0
    as_filter = bool(args) and args[0] == "--nextest-filter"
    if as_filter:
        args = args[1:]
    if not args:
        print(__doc__, file=sys.stderr)
        return 2
    crate, subs = args[0], args[1:]
    fns = []
    for root, _, files in os.walk(crate):
        if "/target" in root:
            continue
        for f in files:
            p = os.path.join(root, f)
            if not f.endswith(".rs") or (subs and not any(s in p for s in subs)):
                continue
            with open(p, encoding="utf-8") as fh:
                fns.extend(functions(fh.read()))
    helpers = {
        n
        for n, t, b in fns
        if not t and "is_root()" in b and "RK_REQUIRE_PRIVILEGED" in b
    }
    call = re.compile(r"\b(" + "|".join(sorted(helpers)) + r")\s*\(") if helpers else None
    names = sorted(
        {
            n
            for n, t, b in fns
            if t and (GATE.search(b) or (call is not None and call.search(b)))
        }
    )
    if as_filter:
        print(" | ".join(f"test(/(^|::){n}$/)" for n in names) or "none()")
    else:
        print("\n".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
