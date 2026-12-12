#!/usr/bin/env python3
"""Lists the root-gated `#[test]`s of one crate (F-290).

A test is root-gated when its body checks for root (`geteuid().is_root()`)
or reads `RK_REQUIRE_PRIVILEGED` / `RK_RT_REQUIRE_E2E`, directly or through
test-only gate helpers (fns or macro_rules under `tests/` or `#[cfg(test)]`
whose body does either, or calls another gate helper; e.g.
`fn privileged(test: &str) -> bool`). Sources are lexed first (F-306), so
braces in char/string/raw-string literals and comments cannot mis-scope a
body, and a gate named only in a comment does not count. The root CI job
runs exactly these tests as root with `RK_REQUIRE_PRIVILEGED=1`, checks
them against the exact recorded set in `root-gated-tests.expected`, and
asserts that every listed test ran and passed, so a test that silently
skips, stops existing or is renamed fails the job instead of hiding.

Usage: root-gated-tests.py <crate-dir> [<file-substring> ...]
  Prints one test function name per line (sorted, unique). With file
  substrings, only source files whose path contains one of them are read.
  `--nextest-filter` as the first argument prints a nextest filter
  expression matching exactly those names instead.

Usage: root-gated-tests.py --self-test
  Runs the lister's built-in fixtures (literals, comments, helper chains,
  product code, ignored tests); exits non-zero if any case lists wrongly.

Usage: root-gated-tests.py --dep-dirs <package> [<package> ...]
  Prints the directory (with a trailing `/`) of each workspace crate under
  `crates/` that the given packages depend on, transitively through path or
  workspace dependencies of any kind, themselves included. The root job
  skips a wave5 push that changes none of them.
"""

import os
import re
import sys

GATE = re.compile(
    r"(?:geteuid|Uid::effective|Uid::current)\(\)\s*\.is_root\(\)"
    r"|\bgeteuid\(\)\s*==\s*0|RK_REQUIRE_PRIVILEGED|RK_RT_REQUIRE_E2E"
)
TEST_ATTR = re.compile(r"#\[\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*test\b")
IGNORE_ATTR = re.compile(r"#\[\s*ignore\b")
FN = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*[<(]")
MACRO = re.compile(r"\bmacro_rules!\s*([A-Za-z_][A-Za-z0-9_]*)\s*[{(\[]")
QUALIFIER = re.compile(
    r"(?:\bpub(?:\s*\([^()]*\))?|\basync|\bunsafe|\bconst|\bextern(?:\s*\"[^\"]*\")?)\s*$"
)
IDENT = re.compile(r"[A-Za-z0-9_]")
RAW_OPEN = re.compile(r'r(#*)"')


def mask(src: str) -> tuple[str, str]:
    """`(code, text)`, both as long as `src` with the same offsets.

    `text` blanks comments (line, doc and nested block comments); `code`
    also blanks the contents of string, byte-string, raw-string and char
    literals, so braces, `fn` or a call inside a literal are not code.
    Lifetimes and loop labels (`'a`) stay code. Newlines are kept.
    """
    code = list(src)
    text = list(src)
    n = len(src)

    def blank(a: int, b: int, both: bool) -> None:
        for k in range(a, min(b, n)):
            if src[k] != "\n":
                code[k] = " "
                if both:
                    text[k] = " "

    i = 0
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j, True)
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j, True)
            i = j
        elif c == "r" and (i == 0 or not IDENT.match(src[i - 1]) or (
            src[i - 1] in "bc" and (i < 2 or not IDENT.match(src[i - 2]))
        )) and RAW_OPEN.match(src, i):
            hashes = len(RAW_OPEN.match(src, i).group(1))
            body = i + 2 + hashes
            close = src.find('"' + "#" * hashes, body)
            j = n if close < 0 else close + 1 + hashes
            blank(body, j - 1 - hashes, False)
            i = j
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, j, False)
            i = j + 1
        elif c == "'":
            if src.startswith("\\", i + 1):
                close = src.find("'", i + 3)
                j = n if close < 0 else close + 1
            elif i + 2 < n and src[i + 2] == "'":
                j = i + 3
            else:
                i += 1  # a lifetime or a label
                continue
            blank(i + 1, j - 1, False)
            i = j
        else:
            i += 1
    return "".join(code), "".join(text)


def block_end(code: str, i: int) -> int:
    """Index just past the brace block opening at `code[i] == "{"`."""
    depth = 0
    for j in range(i, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return j + 1
    return len(code)


def body_span(code: str, start: int) -> tuple[int, int]:
    """The body of the fn whose signature starts at `start`: `(i, i)` for
    a bodiless declaration (`fn f();` in a trait or an extern block)."""
    paren = 0
    for i in range(start, len(code)):
        c = code[i]
        if c in "([":
            paren += 1
        elif c in ")]":
            paren -= 1
        elif paren == 0 and c == ";":
            return i, i
        elif paren == 0 and c == "{":
            return i, block_end(code, i)
    return len(code), len(code)


def attributes(code: str, at: int) -> str:
    """The outer attributes of the item whose keyword starts at `at`."""
    head = code[:at]
    while True:
        head = head.rstrip()
        q = QUALIFIER.search(head)
        if q:
            head = head[: q.start()]
            continue
        break
    attrs = []
    while head.endswith("]"):
        depth = 0
        for k in range(len(head) - 1, -1, -1):
            if head[k] == "]":
                depth += 1
            elif head[k] == "[":
                depth -= 1
                if depth == 0:
                    break
        else:
            break
        if k == 0 or head[k - 1] != "#":
            break
        attrs.append(head[k - 1 :])
        head = head[: k - 1].rstrip()
    return "\n".join(reversed(attrs))


CFG_TEST = re.compile(r"#\[\s*cfg\s*\((?:[^\]]*[(,\s])?test\s*[),]")
MOD = re.compile(r"\bmod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{")


def functions(src: str, test_file: bool = False):
    """`(name, kind, code_body, text_body)` of every fn and macro_rules in
    `src`. kind is "test" (a non-ignored `#[test]`/`#[x::test]` fn),
    "helper" (test-only code: in a file under `tests/` (`test_file`), in a
    `#[cfg(test)]` module or itself `#[cfg(test)]`), "macro" (a test-only
    macro_rules) or "fn" (product code, never a gate helper)."""
    code, text = mask(src)
    test_spans = [
        (m.end() - 1, block_end(code, m.end() - 1))
        for m in MOD.finditer(code)
        if CFG_TEST.search(attributes(code, m.start()))
    ]

    def test_only(at: int, attrs: str) -> bool:
        return test_file or bool(CFG_TEST.search(attrs)) or any(a <= at < b for a, b in test_spans)

    out = []
    for m in FN.finditer(code):
        attrs = attributes(code, m.start())
        a, b = body_span(code, m.end(1))
        if TEST_ATTR.search(attrs):
            if IGNORE_ATTR.search(attrs):
                continue
            kind = "test"
        else:
            kind = "helper" if test_only(m.start(), attrs) else "fn"
        out.append((m.group(1), kind, code[a:b], text[a:b]))
    for m in MACRO.finditer(code):
        if not test_only(m.start(), attributes(code, m.start())):
            continue
        a = m.end() - 1
        close = {"{": "}", "(": ")", "[": "]"}[code[a]]
        depth, b = 0, len(code)
        for j in range(a, len(code)):
            if code[j] == code[a]:
                depth += 1
            elif code[j] == close:
                depth -= 1
                if depth == 0:
                    b = j + 1
                    break
        out.append((m.group(1), "macro", code[a:b], text[a:b]))
    return out


def root_gated(fns) -> list[str]:
    """Names of the non-ignored tests that check for root or a privileged
    run (`GATE`), directly or through gate helpers: a test-only fn or
    macro_rules whose body checks `GATE` (either check alone is enough) or
    calls another gate helper (fixpoint, so helper chains of any depth
    count). Product code that checks for root is never a gate helper."""

    def calls(helpers: set[str], macros: set[str]):
        alts = [rf"(?<![A-Za-z0-9_]){re.escape(h)}\s*(?:::\s*<[^>]*>\s*)?\(" for h in sorted(helpers)]
        alts += [rf"(?<![A-Za-z0-9_]){re.escape(h)}!\s*[({{\[]" for h in sorted(macros)]
        return re.compile("|".join(alts)) if alts else None

    helpers: set[str] = set()
    macros: set[str] = set()
    while True:
        call = calls(helpers, macros)
        grew = False
        for name, kind, cb, tb in fns:
            if kind in ("test", "fn") or name in (macros if kind == "macro" else helpers):
                continue
            if GATE.search(tb) or (call is not None and call.search(cb)):
                (macros if kind == "macro" else helpers).add(name)
                grew = True
        if not grew:
            break
    call = calls(helpers, macros)
    return sorted(
        {
            name
            for name, kind, cb, tb in fns
            if kind == "test" and (GATE.search(tb) or (call is not None and call.search(cb)))
        }
    )


# `--self-test` fixtures: (case, {path: source}, expected root-gated tests).
# Paths under `tests/` are test-only code; others are crate sources.
SELF_TEST = [
    (
        "a '{' char literal does not swallow the next fn",
        {"src/a.rs": """
#[test]
fn plain() { let c = '{'; assert_eq!(c, '{'); }
#[test]
fn gated() { if !rustix::process::geteuid().is_root() { return; } }
"""},
        ["gated"],
    ),
    (
        "a raw string with quotes and a brace stays a literal",
        {"src/a.rs": """
#[test]
fn plain() { let s = r#"say "hi" {"#; let t = br##"}"#"##; assert!(!s.is_empty() && !t.is_empty()); }
#[test]
fn gated() { let _ = std::env::var("RK_REQUIRE_PRIVILEGED"); }
"""},
        ["gated"],
    ),
    (
        "comments are not code: braces in a block comment, a gate named in a comment",
        {"src/a.rs": """
#[test]
fn plain() {
    /* an unbalanced { in a /* nested */ comment */
    // without RK_REQUIRE_PRIVILEGED this would skip: it does not check it
    assert!(true);
}
#[test]
fn other() { assert!(true); }
"""},
        [],
    ),
    (
        "lifetimes and labels are not char literals",
        {"src/a.rs": """
fn pick<'a>(x: &'a str) -> &'a str { 'outer: loop { break 'outer x; } }
#[test]
fn plain() { assert_eq!(pick("{"), "{"); }
#[test]
fn gated() { assert!(rustix::process::geteuid().is_root()); }
"""},
        ["gated"],
    ),
    (
        "a bodiless trait fn does not take the next fn's body",
        {"src/a.rs": """
trait Probe { fn setup(&self); }
#[cfg(test)]
mod tests {
    fn privileged() -> bool {
        rustix::process::geteuid().is_root() || std::env::var("RK_REQUIRE_PRIVILEGED").is_ok()
    }
    #[test]
    fn calls_setup() { let p: &dyn super::Probe = todo!(); p.setup(); }
    #[test]
    fn gated() { if !privileged() { return; } }
}
"""},
        ["gated"],
    ),
    (
        "a helper with only the root check, or only the env check, gates",
        {"tests/a.rs": """
fn need_root() -> bool { rustix::process::geteuid().is_root() }
fn required() -> bool { std::env::var("RK_RT_REQUIRE_E2E").as_deref() == Ok("1") }
#[test]
fn by_root() { if !need_root() { return; } }
#[test]
fn by_env() { if !required() { return; } }
"""},
        ["by_env", "by_root"],
    ),
    (
        "helper chains of any depth gate",
        {"tests/a.rs": """
fn base() -> bool { rustix::process::geteuid().is_root() }
fn mid() -> bool { base() }
fn top(name: &str) -> bool { let _ = name; mid() }
#[test]
fn deep() { if !top("deep") { return; } }
"""},
        ["deep"],
    ),
    (
        "a test-only macro_rules gate helper",
        {"tests/a.rs": """
macro_rules! skip_unless_root {
    () => { if !rustix::process::geteuid().is_root() { return; } };
}
#[test]
fn via_macro() { skip_unless_root!(); }
"""},
        ["via_macro"],
    ),
    (
        "product code that checks for root is not a gate helper",
        {"src/a.rs": """
pub fn unshare_flag() -> &'static str {
    if rustix::process::geteuid().is_root() { "-m" } else { "-rm" }
}
#[cfg(test)]
mod tests {
    #[test]
    fn uses_product() { assert!(!super::unshare_flag().is_empty()); }
}
"""},
        [],
    ),
    (
        "ignored tests are skipped; async and path test attributes count",
        {"tests/a.rs": """
#[test]
#[ignore = "manual"]
fn ignored() { assert!(rustix::process::geteuid().is_root()); }
#[tokio::test(flavor = "multi_thread")]
async fn tokio_gated() { assert!(rustix::process::geteuid().is_root()); }
#[test]
pub(crate) fn qualified() { let _ = std::env::var("RK_REQUIRE_PRIVILEGED"); }
"""},
        ["qualified", "tokio_gated"],
    ),
]


def self_test() -> int:
    """Runs the `SELF_TEST` fixtures; 0 when every case lists exactly its
    expected tests."""
    bad = 0
    for case, files, want in SELF_TEST:
        fns = []
        for path, src in files.items():
            fns.extend(functions(src, path.startswith("tests/")))
        got = root_gated(fns)
        ok = got == sorted(want)
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {case}" + ("" if ok else f": got {got}, want {sorted(want)}"))
    print(f"self-test: {len(SELF_TEST) - bad}/{len(SELF_TEST)} cases ok")
    return 1 if bad else 0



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
    if args == ["--self-test"]:
        return self_test()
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
                top = os.path.relpath(p, crate).split(os.sep)[0]
                fns.extend(functions(fh.read(), top in ("tests", "benches")))
    names = root_gated(fns)
    if as_filter:
        print(" | ".join(f"test(/(^|::){n}$/)" for n in names) or "none()")
    else:
        print("\n".join(names))
    return 0


if __name__ == "__main__":
    sys.exit(main())
