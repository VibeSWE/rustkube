#!/usr/bin/env python3
"""Classify upstream node e2e (test/e2e_node) [NodeConformance] specs by the kubelet facilities they need.

Offline generator of tools/e2e-node/node-conformance-v1.38.0.tsv (checked in; plan.py reads it). Inputs:
  --dry-run-json  `e2e_node.test --ginkgo.dry-run --ginkgo.focus='\\[NodeConformance\\]'
                  --ginkgo.json-report=<file>` of the pinned e2e_node.test (kubernetes-test-linux-amd64
                  v1.38.0, sha256 in conformance/ledger.toml)
                  Repeatable: some specs register only on some hosts (AppArmor: "when running with
                  AppArmor" where it is enabled, "... without AppArmor" elsewhere; isAppArmorEnabled() is
                  also true for a --node-name containing "-ubuntu-"), so the list is the union of a plain
                  dry-run and one with --node-name=dry-ubuntu-host; plan.py keeps what the host registers.
  --source        a kubernetes/kubernetes checkout at the same tag (test/e2e_node is enough)

A spec "needs" a facility when the code that runs for it calls, directly or through any function of
the test/e2e_node package that does, one of the seed helpers below:
  kubelet-config   rewrites the kubelet's configuration file and restarts it (tempSetCurrentKubeletConfig,
                   updateKubeletConfig, ...): needs a `*kubelet*` systemd unit reading ./kubelet-config
  kubelet-restart  stops / restarts / kills the kubelet unit (restartKubelet, mustStopKubelet, ...)
  cri              dials the CRI runtime socket directly (getCRIClient, the CRI fault-injection proxy)
  podresources     dials the kubelet podresources gRPC socket
The code that runs for a spec is its leaf body plus the own code (BeforeEach/AfterEach/JustBeforeEach,
tempSetCurrentKubeletConfig, ...) of every enclosing container, excluding sibling nodes. Specs from the
shared test/e2e/common tree cannot reach those package helpers and need nothing.

Usage: classify.py --dry-run-json all-nc.json [--dry-run-json all-nc-apparmor.json] --source <k8s checkout>
                   --out node-conformance-v1.38.0.tsv
"""
import argparse
import json
import os
import re
import sys

SEEDS = {
    "kubelet-config": {"tempSetCurrentKubeletConfig", "updateKubeletConfig", "updateKubeletConfigWithOptions",
                       "setKubeletConfig", "updateKubeletConfigIfNeeded", "WriteKubeletConfigFile",
                       "updateKubeletConfigWithDropin"},
    "kubelet-restart": {"restartKubelet", "mustStopKubelet", "withStoppedKubelet", "stopKubelet",
                        "startKubelet", "killKubelet"},
    "cri": {"getCRIClient", "addCRIProxyInjector", "resetCRIProxyInjector", "e2eCriProxy"},
    "podresources": {"getV1NodeDevices", "getV1alpha1NodeDevices"},
}
# Seeds called package-qualified (`podresources.GetV1Client(...)`): matched after a `.` too.
QUALIFIED_SEEDS = {"podresources": {"GetV1Client", "GetV1alpha1Client"}}
NEEDS = tuple(SEEDS)
# A bare identifier (not a `.field` / `.Method` / `pkg.Func` selector).
_BARE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)")
_QUALIFIED = re.compile(r"\.([A-Za-z_]\w*)")
# Package-level functions only: a method name (`func (x *T) Get(`) would make every `.Get(` match.
_FUNC = re.compile(r"^func\s+([A-Za-z_]\w*)\s*[\[(]", re.M)
_NODE = re.compile(r"\b(?:ginkgo\.|f\.|framework\.)?(?:It|Context|Describe|When|SIGDescribe|DescribeTable|Entry)\(")
NODE_PKG = "test/e2e_node/"


def strip_code(src):
    """Blank out comments and string/rune literals (keeping offsets and newlines)."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
        elif c == "`":
            j = src.find("`", i + 1)
            j = n if j < 0 else j + 1
        else:
            i += 1
            continue
        for k in range(i, j):
            if out[k] != "\n":
                out[k] = " "
        i = j
    return "".join(out)


def match_brace(code, open_at):
    depth = 0
    for k in range(open_at, len(code)):
        if code[k] == "{":
            depth += 1
        elif code[k] == "}":
            depth -= 1
            if depth == 0:
                return k
    return len(code) - 1


def line_offset(code, line):
    off = 0
    for _ in range(line - 1):
        off = code.index("\n", off) + 1
    return off


def node_span(code, start):
    """[body_open, body_close] of the ginkgo node starting at offset `start`: its first func literal.
    Entry() rows have no body: (start, end of the call's line)."""
    m = re.compile(r"\bfunc\s*\(").search(code, start)
    eol = code.find("\n", start)
    paren = code.find("(", start)
    # the func literal must belong to this call (before the call's closing paren on a later line)
    if m is None:
        return None
    k, depth = paren, 0
    while k < len(code):
        if code[k] == "(":
            depth += 1
        elif code[k] == ")":
            depth -= 1
            if depth == 0:
                break
        k += 1
    if m.start() > k:
        return (start, eol)
    brace = code.index("{", m.end())
    return (brace, match_brace(code, brace))


def own_code(code, span):
    """The text of `span` minus every nested ginkgo node inside it."""
    s, e = span
    keep = []
    pos = s + 1
    for m in _NODE.finditer(code, s + 1, e):
        if m.start() < pos:
            continue
        inner = node_span(code, m.start())
        if inner is None:
            continue
        keep.append(code[pos:m.start()])
        pos = inner[1] + 1
    keep.append(code[pos:e])
    return "".join(keep)


class Package:
    """The test/e2e_node package: stripped sources and the transitive closure of the seed helpers."""

    def __init__(self, root):
        self.files = {}
        for name in sorted(os.listdir(root)):
            if name.endswith(".go"):
                with open(os.path.join(root, name), encoding="utf-8") as f:
                    self.files[name] = strip_code(f.read())
        bodies = {}
        for code in self.files.values():
            for m in _FUNC.finditer(code):
                brace = code.find("{", m.end())
                if brace >= 0:
                    bodies.setdefault(m.group(1), []).append(code[brace:match_brace(code, brace) + 1])
        self.reach = {}
        for need, seeds in SEEDS.items():
            names = set(seeds)
            changed = True
            while changed:
                changed = False
                for fn, bs in bodies.items():
                    if fn in names:
                        continue
                    if any(self._uses(b, need, names) for b in bs):
                        names.add(fn)
                        changed = True
            self.reach[need] = names

    @staticmethod
    def _uses(text, need, names):
        return bool(set(_BARE.findall(text)) & names
                    or set(_QUALIFIED.findall(text)) & QUALIFIED_SEEDS.get(need, set()))

    def needs(self, text):
        return [n for n in NEEDS if self._uses(text, n, self.reach[n])]


def spec_name(s):
    """The spec's full text. Ginkgo leaves out empty container texts, so its JUnit names do too."""
    return " ".join(t for t in s["ContainerHierarchyTexts"] + [s["LeafNodeText"]] if t)


def classify(report, pkg):
    rows = []
    for s in [r for suite in report for r in suite.get("SpecReports") or []]:
        if s.get("LeafNodeType") != "It" or s.get("State") != "passed":
            continue
        locs = (s.get("ContainerHierarchyLocations") or []) + [s["LeafNodeLocation"]]
        text = []
        for i, loc in enumerate(locs):
            fn = loc["FileName"]
            if NODE_PKG not in fn:
                continue
            code = pkg.files.get(os.path.basename(fn))
            if code is None:
                raise SystemExit(f"{fn}: not in --source")
            span = node_span(code, line_offset(code, loc["LineNumber"]))
            if span is None:
                continue
            leaf = i == len(locs) - 1
            text.append(code[span[0]:span[1] + 1] if leaf else own_code(code, span))
        rows.append((spec_name(s), pkg.needs("\n".join(text))))
    names = [n for n, _ in rows]
    if len(set(names)) != len(names):
        raise SystemExit("duplicate spec names in the dry-run report")
    return sorted(rows)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run-json", required=True, action="append",
                    help="ginkgo dry-run JSON report; repeat for host-conditional variants (union)")
    ap.add_argument("--source", required=True, help="kubernetes/kubernetes checkout at the e2e_node.test tag")
    ap.add_argument("--out", required=True)
    ap.add_argument("--version", default="v1.38.0")
    a = ap.parse_args(argv)
    pkg = Package(os.path.join(a.source, "test", "e2e_node"))
    merged = {}
    for path in a.dry_run_json:
        with open(path, encoding="utf-8") as f:
            merged.update(classify(json.load(f), pkg))
    rows = sorted(merged.items())
    with open(a.out, "w", encoding="utf-8") as f:
        f.write(f"# Upstream e2e_node.test {a.version} [NodeConformance] specs (ginkgo dry-run), one per line:\n"
                "# <needs>\\t<spec name>; needs = '-' or a comma list of " + ", ".join(NEEDS) + ".\n"
                "# Generated by tools/e2e-node/classify.py from the pinned binary and the same-tag source; the union\n"
                "# of every host variant (AppArmor on / off): plan.py keeps the specs the host registers.\n")
        for name, needs in rows:
            f.write(f"{','.join(needs) or '-'}\t{name}\n")
    counts = {n: sum(1 for _, x in rows if n in x) for n in NEEDS}
    print(f"{len(rows)} specs; " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
