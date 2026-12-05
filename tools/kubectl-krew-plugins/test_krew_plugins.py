#!/usr/bin/env python3
"""Phase-2 test-gate `test-kubectl-krew-plugins`: real, unmodified krew-installed
kubectl plugins (`ctx`, `ns`, `tree`, `neat`, `who-can`, `view-secret`, `stern`)
plus `kubectl plugin list` discovery, driven through pinned `kubectl` v1.37 against
a live HTTPS `rk-apiserver` (`client_go_harness`: real mTLS authn, RBAC authz,
built-in admission, ReplicaSet/Deployment/GC controllers, and a live mTLS
`rk-kubelet-streaming` CRI log server behind `node_proxy`).

Install (offline after the first run, reproducible):
  * `pins.json` pins a krew-index git commit plus every plugin's version, archive
    URL and SHA256 for linux/amd64 + linux/arm64. The index checkout is cached at
    exactly that commit; each manifest is re-checked to still carry the pinned
    version/URL/SHA256; the krew bootstrap archive is cached and SHA256-verified.
  * An isolated cached `KREW_ROOT` is built once per pin set: the pinned krew binary
    bootstraps itself (`krew install --no-update-index krew`) and `kubectl krew install
    --no-update-index ctx ns tree neat who-can view-secret stern` installs every plugin
    from the pinned index (krew verifies each archive SHA256 against the manifest).
    Every run re-verifies it (index commit, `kubectl krew list`, receipts, recorded
    binary SHA256s) and rebuilds it on any drift.

Exit criteria exercised (all through `kubectl <plugin>` dispatch):
  1. `kubectl plugin list` discovers exactly the 8 krew binaries, no warnings.
  2. `kubectl ctx`: list / switch / `-` / `-c` / rename / unknown-context error on a
     multi-context kubeconfig, each switch proven live via SelfSubjectReview
     (`kubectl auth whoami`) and an RBAC 403 for the read-only identity.
  3. `kubectl ns`: list == live namespace list, switch (validated by a live GET), `-`,
     `-c`, unknown-namespace error, and a namespaced create landing in the switched
     namespace.
  4. `kubectl tree`: Deployment -> ReplicaSet -> Pods (controller-created) plus a
     Deployment-owned ConfigMap and Pod-owned Secret, rendered exactly (prefixes,
     kind/name sort order, READY/STATUS from live conditions) via discovery + dynamic
     list across every listable namespaced resource.
  5. `kubectl neat`: stdin (`kubectl get -o yaml | kubectl neat`) and `neat get --`
     modes strip managedFields/status/uid/resourceVersion/creationTimestamp/
     generation/last-applied, keep only live data, and the result server-side
     dry-run applies cleanly.
  6. `kubectl who-can`: RAW unfiltered byte-exact stdout, stderr, and complete `-o json`
     (captured as bytes, never through a newline-translating text pipe) verified against
     authoritative golden outputs captured from real pinned upstream `kube-apiserver
     v1.37.3` + `etcd` (`golden_who_can.json`, zero filtered rows, plus optional live
     diffing against a disposable `--live-reference`) for resource, resourceName,
     subresource, non-resource URL and `-A` queries, plus the SelfSubjectAccessReview
     warning path (`--as`) and error paths; every listed subject is confirmed allowed (and
     every decoy denied) by a live SubjectAccessReview. An external
     `--reference-kubeconfig` only ever receives GET/LIST fixture checks: who-can is never
     run against it (its permission check POSTs a SelfSubjectAccessReview), which the gate
     proves from the HTTP methods the server actually received. Those checks compare
     content, not names: each pre-seeded Role/ClusterRole must carry the fixture's `rules`
     and each binding its `roleRef` and `subjects`.
  7. `kubectl view-secret`: single key, `--all`, sole-key auto-select, stringData,
     multi-line values, missing secret/key errors, all equal to live decoded data.
  8. `kubectl stern deployment/<name>`: watch + follow across two pods, a container
     restart (new containerID + `1.log`: upstream `+`/`-`/`+` tail lifecycle, the old
     stream ending at EOF exactly like kubelet) and a pod restart (pod deleted and
     replaced by the ReplicaSet), with zero lost and zero duplicated lines; plus
     `kubectl logs -f` returning cleanly on container restart AND on a completed/
     terminated Pod while `0.log` remains intact on disk, and `stern --no-follow`.

`--self-test` runs the pure helpers' unit checks (tabwriter, RBAC matcher, tree prefix,
subset) without a harness; every check uses `expect()` so `PYTHONOPTIMIZE` can't strip it.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKEW_DIR = REPO_ROOT / "tools" / "kubectl-skew-harness"
PINS_FILE = Path(__file__).resolve().parent / "pins.json"
GOLDEN_WHO_CAN_FILE = Path(__file__).resolve().parent / "golden_who_can.json"

sys.path.insert(0, str(SKEW_DIR))
from skewharness import controlplane as skew_controlplane  # noqa: E402
from skewharness import install as skew_install  # noqa: E402
from skewharness.util import (  # noqa: E402
    Interrupted,
    SignalGuard,
    defer_signals,
    kill_children,
    kill_process_group,
    register_child,
    run_in_group,
    unregister_child,
)

DEFAULT_STARTUP_TIMEOUT_S = 30.0
NODE_NAME = "worker-1"
PAUSE_IMAGE = "registry.k8s.io/pause:3.10.1"
PLUGIN_ORDER = ("ctx", "ns", "tree", "neat", "who-can", "view-secret", "stern")
RBAC_GROUP = "rbac.authorization.k8s.io"
# kubectl resource name of each kind in `Gate._rbac_fixture_objects`.
RBAC_FIXTURE_RESOURCES = {
    "Namespace": "namespace",
    "ServiceAccount": "serviceaccount",
    "Role": "role",
    "RoleBinding": "rolebinding",
    "ClusterRole": "clusterrole",
    "ClusterRoleBinding": "clusterrolebinding",
}


def expect(cond: object, msg: object = "assertion failed") -> None:
    """Always-on check that cannot be stripped by `python3 -O` / `PYTHONOPTIMIZE`."""
    if not cond:
        raise AssertionError(str(msg))


def expect_ok(res: subprocess.CompletedProcess, context: str) -> None:
    expect(
        res.returncode == 0,
        f"{context}: rc={res.returncode} stdout={res.stdout[-2000:]!r} stderr={res.stderr[-2000:]!r}",
    )


def expect_fail(res: subprocess.CompletedProcess, context: str) -> None:
    """Clean non-zero exit (`0 < rc < 124`): not success, timeout or signal death."""
    expect(
        0 < res.returncode < 124,
        f"{context}: expected clean failure (0 < rc < 124), got rc={res.returncode} "
        f"stdout={res.stdout!r} stderr={res.stderr!r}",
    )


def run_in_group_bytes(
    cmd: list[str], input: bytes | None, timeout: float | None, env: dict, cwd
) -> tuple[int | None, bytes, bytes]:
    """Byte-exact twin of `skewharness.util.run_in_group` for checks that compare raw output.

    `run_in_group` opens the child's pipes with `text=True`, i.e. universal-newline
    decoding: `\r\n` and a lone `\r` both reach the caller as `\n`, so a "byte-exact"
    comparison of its result cannot tell CRLF output from an LF golden. This runner has the
    same process semantics (own session, registered for signal-safe cleanup, the *whole
    process group* killed on timeout or interrupt) but hands back stdout and stderr as the
    exact bytes the child wrote. Returns (rc or None on timeout, stdout, stderr)."""
    p: subprocess.Popen[bytes] | None = None
    try:
        with defer_signals():
            p = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE if input is not None else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                cwd=cwd,
                start_new_session=True,
            )
            register_child(p, pgid=p.pid)
        try:
            out, err = p.communicate(input, timeout=timeout)
            return p.returncode, out, err
        except subprocess.TimeoutExpired:
            kill_process_group(p, signal.SIGKILL)
            try:
                out, err = p.communicate(timeout=5)
            except subprocess.TimeoutExpired:  # a grandchild escaped the group and holds the pipes
                p.kill()
                out, err = b"", b""
            return None, out or b"", err or b""
    except BaseException:
        if p is not None:
            kill_process_group(p, signal.SIGKILL)
            p.wait()
        raise
    finally:
        if p is not None:
            kill_process_group(p, signal.SIGKILL)  # workers of an exited leader
            for pipe in (p.stdin, p.stdout, p.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            unregister_child(p)


def golden_bytes(text: str) -> bytes:
    """A golden string as the exact UTF-8 bytes the upstream command wrote."""
    return text.encode("utf-8")


# ---------------------------------------------------------------------------------
# Pure helpers (covered by --self-test)
# ---------------------------------------------------------------------------------


def go_tabwriter(rows: list[list[str]], padding: int = 2) -> str:
    """Render one Go `text/tabwriter` column block as who-can configures it
    (`Init(out, 0, 8, 2, ' ', 0)`): every row is `cell\\t...\\tlast\\n`; all cells but
    the last are padded to `max(rune width) + padding`; the last cell is emitted
    verbatim (so empty trailing cells leave the previous column's padding)."""
    if not rows:
        return ""
    ncols = len(rows[0])
    expect(all(len(r) == ncols for r in rows), f"ragged tabwriter block: {rows!r}")
    widths = [max(len(r[c]) for r in rows) + padding for c in range(ncols - 1)]
    out = []
    for r in rows:
        line = "".join(cell.ljust(widths[i]) for i, cell in enumerate(r[:-1])) + r[-1]
        out.append(line + "\n")
    return "".join(out)


def tree_print_prefix(p: str) -> str:
    """Port of kubectl-tree v0.6.0 `printPrefix` (`├─`/`└─`/`│ ` drawing)."""
    first, last, pipe = "├─", "└─", "│ "
    if p.endswith(first):
        p = p.replace(first, pipe, p.count(first) - 1)
    else:
        p = p.replace(first, pipe)
    if p.endswith(last):
        p = p.replace(last, "  ", p.count(last) - 1)
    else:
        p = p.replace(last, "  ")
    return p


def tree_expected_names(node: tuple[str, list], prefix: str = "") -> list[str]:
    """Expected NAME column for a `(Kind/name, [children...])` tree, children already
    in kubectl-tree order (Kind, then name)."""
    label, children = node
    out = [tree_print_prefix(prefix) + label]
    for i, child in enumerate(children):
        p = prefix + ("└─" if i == len(children) - 1 else "├─")
        out.extend(tree_expected_names(child, p))
    return out


def parse_columns(text: str) -> list[dict[str, str]]:
    """Parse an aligned table (uitable / tabwriter) by its header column offsets."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    expect(lines, f"empty table output: {text!r}")
    header = lines[0]
    cols = [(m.group(0), m.start()) for m in re.finditer(r"\S+", header)]
    rows = []
    for ln in lines[1:]:
        row = {}
        for i, (name, start) in enumerate(cols):
            end = cols[i + 1][1] if i + 1 < len(cols) else len(ln)
            row[name] = ln[start:end].strip()
        rows.append(row)
    return rows


def is_subset(small: object, big: object) -> bool:
    """`small` only contains data present in `big` (dict keys recursively; every list
    element of `small` is a subset of some element of the same list in `big`)."""
    if isinstance(small, dict):
        return isinstance(big, dict) and all(k in big and is_subset(v, big[k]) for k, v in small.items())
    if isinstance(small, list):
        return isinstance(big, list) and all(any(is_subset(s, b) for b in big) for s in small)
    return small == big


def who_can_listed_subjects(raw_text: str) -> list[tuple[bool, dict]]:
    """Extract `(is_rolebinding, subject_dict)` pairs from raw unfiltered `who-can` text."""
    subjects: list[tuple[bool, dict]] = []
    for block in raw_text.rstrip("\n").split("\n\n"):
        lines = block.splitlines()
        if not lines:
            continue
        is_rb = lines[0].startswith("ROLEBINDING")
        is_crb = lines[0].startswith("CLUSTERROLEBINDING")
        if not (is_rb or is_crb):
            continue
        for r in parse_columns(block):
            subj: dict = {"kind": r["TYPE"], "name": r["SUBJECT"]}
            if r["SA-NAMESPACE"]:
                subj["namespace"] = r["SA-NAMESPACE"]
            subjects.append((is_rb, subj))
    return subjects


def self_test() -> int:
    # tabwriter: exact bytes captured from kubectl-who-can v0.4.0 output.
    got = go_tabwriter(
        [
            ["ROLEBINDING", "NAMESPACE", "SUBJECT", "TYPE", "SA-NAMESPACE"],
            ["alice-reads", "team-a", "alice", "User", ""],
            ["alice-reads", "team-a", "devs", "Group", ""],
        ]
    )
    expect(
        got
        == "ROLEBINDING  NAMESPACE  SUBJECT  TYPE   SA-NAMESPACE\n"
        "alice-reads  team-a     alice    User   \n"
        "alice-reads  team-a     devs     Group  \n",
        repr(got),
    )
    # Golden fixture exists, records an upstream kube-apiserver version, and carries all 8 cases.
    golden = json.loads(GOLDEN_WHO_CAN_FILE.read_text(encoding="utf-8"))
    expect(golden["upstream"]["server_version"]["gitVersion"].startswith("v1."), "golden upstream version")
    expect(len(golden["cases"]) == 8, f"expected 8 who-can golden cases, got {len(golden['cases'])}")
    # kubectl-tree prefixes.
    tree = ("Deployment/d", [("ConfigMap/c", []), ("ReplicaSet/r", [("Pod/a", [("Secret/s", [])]), ("Pod/b", [])])])
    expect(
        tree_expected_names(tree)
        == ["Deployment/d", "├─ConfigMap/c", "└─ReplicaSet/r", "  ├─Pod/a", "  │ └─Secret/s", "  └─Pod/b"],
        repr(tree_expected_names(tree)),
    )
    expect(is_subset({"a": [{"x": 1}]}, {"a": [{"x": 1, "y": 2}, {"z": 3}], "b": 1}), "subset")
    expect(not is_subset({"a": [{"x": 2}]}, {"a": [{"x": 1}]}), "not subset")
    rows = parse_columns("A    B  C\nx         z\nlong y  w\n")
    expect(rows == [{"A": "x", "B": "", "C": "z"}, {"A": "long", "B": "y", "C": "w"}], repr(rows))

    # P1-4: cached kubectl-krew symlink & SHA-256 verification MUST reject/rebuild BEFORE execution,
    # and _verify MUST invoke the verified kubectl-krew binary directly (immune to decoy PATH entries).
    _self_test_krew_cache_verification()
    _self_test_krew_verify_immune_to_decoy_path()
    # R3 P1-3: who-can comparison is raw (one dropped system:* row/entry MUST fail).
    _self_test_who_can_raw_unfiltered()
    # R6 finding 4: the stern comparison is ordered per container stream (reordered lines MUST fail).
    _self_test_stern_order()
    # R4 P0-5: ... and byte-exact through the real command runner (CRLF vs LF MUST fail).
    _self_test_who_can_byte_exact_through_command_runner()
    # R3 P1-5 / R4 P1-6: --reference-kubeconfig MUST be strictly read-only (only HTTP GETs reach it,
    # the who-can plugin is never run against it), and --live-reference honours the sandbox guard.
    _self_test_reference_kubeconfig_readonly()
    # R5 P1-6: ... and its fixtures are verified by content (rules, roleRef, subjects): a
    # same-name RoleBinding with another subject, or a Role with another rule, MUST fail.
    _self_test_reference_fixture_content()
    _self_test_live_reference_requires_sandbox()
    # P2-2: HarnessServer.__exit__ MUST run _kill() even if Interrupted fires during graceful shutdown.
    _self_test_harness_interrupt_cleanup()
    # P2-3: parse_args MUST resolve relative --cache-dir and --kubectl-cache-dir immediately.
    _self_test_parse_args_absolute()

    print("test-kubectl-krew-plugins: self-test OK", flush=True)
    return 0


def stern_streams(lines: list[str]) -> dict[tuple[str, str], list[str]]:
    """Split stern's `<pod> <container> <message>` lines into one ordered list of messages
    per `(pod, container)` stream. A line that does not have that shape is kept under the
    stream `("", "")` so it can never be dropped silently."""
    streams: dict[tuple[str, str], list[str]] = {}
    for ln in lines:
        parts = ln.split(" ", 2)
        key, msg = ((parts[0], parts[1]), parts[2]) if len(parts) == 3 else (("", ""), ln)
        streams.setdefault(key, []).append(msg)
    return streams


def stern_order_mismatches(got: list[str], want: list[str]) -> list[str]:
    """Compare stern output with the lines the containers wrote, IN ORDER PER STREAM.

    stern prints the streams of several containers interleaved in arrival order, so the
    order between two streams is not defined. Within one `(pod, container)` stream it is:
    the lines must be exactly the ones written, in the order written. A lost, duplicated,
    foreign or reordered line is a mismatch (a `sorted()` comparison accepts the last)."""
    got_s, want_s = stern_streams(got), stern_streams(want)
    out: list[str] = []
    for key in sorted(set(got_s) | set(want_s)):
        g, w = got_s.get(key, []), want_s.get(key, [])
        if g == w:
            continue
        at = next((i for i, (x, y) in enumerate(zip(g, w)) if x != y), min(len(g), len(w)))
        kind = "reordered" if sorted(g) == sorted(w) else "lost/duplicated/foreign"
        out.append(
            f"stream {key[0]}/{key[1]}: {kind} lines, first difference at line {at}: "
            f"got {g[at:at + 3]!r} want {w[at:at + 3]!r} ({len(g)} got, {len(w)} want)"
        )
    return out


def _self_test_stern_order() -> None:
    """R6 finding 4 regression: the stern comparison is ordered per container stream.

    Each seeded difference keeps the multiset of lines intact or nearly intact; comparing
    `sorted()` outputs accepted the reordered ones. All of them must be reported."""
    want = [f"pod-a app a-{i}" for i in range(4)] + [f"pod-b app b-{i}" for i in range(3)]
    a, b = want[:4], want[4:]
    # Interleaving BETWEEN streams is how stern prints and is accepted.
    interleaved = [a[0], b[0], a[1], a[2], b[1], b[2], a[3]]
    expect(not stern_order_mismatches(interleaved, want), stern_order_mismatches(interleaved, want))
    expect(not stern_order_mismatches(b + a, want), "streams printed one after the other")
    seeded = {
        "two lines of one stream swapped": [a[0], a[2], a[1], a[3], *b],
        "a late line printed first": [a[3], *a[:3], *b],
        "one stream reversed": [*a, *reversed(b)],
        "a line lost": [*a[:3], *b],
        "a line duplicated": [*a, a[3], *b],
        "a line moved to another stream": [*a[:3], "pod-b app a-3", *b],
        "an unexpected line": [*a, *b, "stern: warning"],
    }
    for what, got in seeded.items():
        errs = stern_order_mismatches(got, want)
        expect(errs, f"stern comparison accepted {what}: {got!r}")
    for what in ("two lines of one stream swapped", "a late line printed first", "one stream reversed"):
        got = seeded[what]
        expect(sorted(got) == sorted(want), f"{what}: the seeded difference must be a pure reordering")
        expect("reordered" in stern_order_mismatches(got, want)[0], f"{what}: not reported as reordered")
    expect(stern_streams(["x"]) == {("", ""): ["x"]}, "malformed line kept")


def _self_test_krew_cache_verification() -> None:
    """P1-4 regression: tampered kubectl-krew binary or escaping symlink in a warm cache
    is rejected and rebuilt BEFORE kubectl or kubectl-krew is ever executed."""
    pins = json.loads(PINS_FILE.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="rk-krew-selftest-") as td:
        tdp = Path(td)
        sentinel = tdp / "EXECUTED"
        fake_kubectl = tdp / "kubectl"
        fake_kubectl.write_text(f"#!/bin/sh\necho kubectl >> {sentinel}\nexit 0\n", encoding="utf-8")
        fake_kubectl.chmod(0o755)

        cache = tdp / "cache"
        workdir = tdp / "work"
        workdir.mkdir()

        def seed_fake_cache(krew_install: KrewInstall, *, mode: str) -> None:
            idx = pins["krew_index"]
            idx_dir = krew_install.root / "index" / "default"
            idx_dir.mkdir(parents=True, exist_ok=True)
            _git(["init", "-q", "."], idx_dir)
            _git(["config", "user.email", "t@example.com"], idx_dir)
            _git(["config", "user.name", "t"], idx_dir)
            _git(["remote", "add", "origin", idx["url"]], idx_dir)
            (idx_dir / "stub").write_text("x", encoding="utf-8")
            _git(["add", "."], idx_dir)
            _git(["commit", "-q", "-m", "stub"], idx_dir)
            _git(["branch", "-M", "master"], idx_dir)
            # Point pins index commit to this local commit so _index_ok passes and we
            # specifically exercise the kubectl-krew symlink & SHA-256 gate!
            krew_install.pins = json.loads(json.dumps(pins))
            krew_install.pins["krew_index"]["commit"] = _git(["rev-parse", "HEAD"], idx_dir)

            krew_install.bin_dir.mkdir(parents=True, exist_ok=True)
            receipts = krew_install.root / "receipts"
            receipts.mkdir(parents=True, exist_ok=True)
            digests = {}
            for name, spec in krew_install.pins["plugins"].items():
                art_sha = spec["artifacts"][krew_install.platform]["sha256"]
                (receipts / f"{name}.yaml").write_text(
                    f"spec:\n  version: {spec['version']}\n  platforms:\n  - sha256: {art_sha}\nstatus:\n  source:\n    name: default\n",
                    encoding="utf-8",
                )
                pdir = krew_install.root / "store" / name / spec["version"]
                pdir.mkdir(parents=True, exist_ok=True)
                pbin = pdir / spec["bin"]
                pbin.write_text(f"#!/bin/sh\necho {name} >> {sentinel}\nexit 0\n", encoding="utf-8")
                pbin.chmod(0o755)
                link = krew_install.bin_dir / spec["bin"]
                if name == "krew" and mode == "escape":
                    outside = tdp / "outside-krew"
                    outside.write_text(f"#!/bin/sh\necho outside >> {sentinel}\nexit 0\n", encoding="utf-8")
                    outside.chmod(0o755)
                    link.symlink_to(outside)
                    digests[spec["bin"]] = sha256_file(outside)
                elif name == "krew" and mode == "regular":
                    link.write_text(f"#!/bin/sh\necho regular >> {sentinel}\nexit 0\n", encoding="utf-8")
                    link.chmod(0o755)
                    digests[spec["bin"]] = sha256_file(link)
                else:
                    link.symlink_to(pbin)
                    digests[spec["bin"]] = sha256_file(pbin)
            # Even if an attacker also forged .rk-verified.json, verification MUST fail!
            (krew_install.root / KrewInstall.MARKER).write_text(json.dumps(digests), encoding="utf-8")

        for mode in ("bad_sha", "escape", "regular"):
            rebuilt = []

            class ProbingKrewInstall(KrewInstall):
                def _fresh_install(self) -> None:
                    rebuilt.append(True)
                    raise RuntimeError("rebuild-triggered")

            ki = ProbingKrewInstall(pins, cache, fake_kubectl, workdir)
            shutil.rmtree(ki.root, ignore_errors=True)
            seed_fake_cache(ki, mode=mode)
            # 1. Direct _verify(record=False) MUST fail without executing kubectl or kubectl-krew.
            failed = False
            try:
                ki._verify(record=False)
            except AssertionError:
                failed = True
            expect(failed, f"tampered cache (mode={mode}) unexpectedly passed _verify")
            expect(not sentinel.exists(), f"tampered cache (mode={mode}) executed binary before verification!")

            # 2. install() MUST reject the warm cache and trigger rebuild without executing it.
            try:
                ki.install()
            except RuntimeError as e:
                expect(str(e) == "rebuild-triggered", f"unexpected error: {e}")
            expect(rebuilt == [True], f"tampered cache (mode={mode}) did not trigger rebuild")
            expect(not sentinel.exists(), f"install() executed tampered binary (mode={mode}) before rebuild!")


def _self_test_krew_verify_immune_to_decoy_path() -> None:
    """R3 P1-4 regression: decoy `kubectl-krew-list` / `kubectl-krew-install` executables on
    PATH MUST NOT preempt the verified `kubectl-krew` binary, neither during
    `KrewInstall._verify` (`list`) nor at the fresh-install call site (`install`)."""
    pins = json.loads(PINS_FILE.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="rk-krew-decoy-") as td:
        tdp = Path(td)
        decoy_sentinel = tdp / "DECOY_RAN"
        kubectl_sentinel = tdp / "KUBECTL_RAN"
        verified_log = tdp / "VERIFIED_RAN"
        fake_kubectl_dir = tdp / "kubectl-bin"
        fake_kubectl_dir.mkdir()
        fake_kubectl = fake_kubectl_dir / "kubectl"
        # Emulates kubectl's longest-match plugin dispatch: `kubectl krew <sub>` prefers a
        # `kubectl-krew-<sub>` found on PATH over `kubectl-krew <sub>`.
        fake_kubectl.write_text(
            f"#!/bin/sh\necho kubectl >> {kubectl_sentinel}\n"
            'if [ "$1" = krew ] && command -v "kubectl-krew-$2" >/dev/null; then sub="$2"; shift 2; exec "kubectl-krew-$sub" "$@"; fi\n'
            'shift; exec kubectl-krew "$@"\n',
            encoding="utf-8",
        )
        fake_kubectl.chmod(0o755)

        cache = tdp / "cache"
        workdir = tdp / "work"
        workdir.mkdir()
        ki = KrewInstall(pins, cache, fake_kubectl, workdir)
        shutil.rmtree(ki.root, ignore_errors=True)

        idx = pins["krew_index"]
        idx_dir = ki.root / "index" / "default"
        idx_dir.mkdir(parents=True, exist_ok=True)
        _git(["init", "-q", "."], idx_dir)
        _git(["config", "user.email", "t@example.com"], idx_dir)
        _git(["config", "user.name", "t"], idx_dir)
        _git(["remote", "add", "origin", idx["url"]], idx_dir)
        (idx_dir / "stub").write_text("x", encoding="utf-8")
        _git(["add", "."], idx_dir)
        _git(["commit", "-q", "-m", "stub"], idx_dir)
        _git(["branch", "-M", "master"], idx_dir)
        ki.pins = json.loads(json.dumps(pins))
        ki.pins["krew_index"]["commit"] = _git(["rev-parse", "HEAD"], idx_dir)

        ki.bin_dir.mkdir(parents=True, exist_ok=True)
        receipts = ki.root / "receipts"
        receipts.mkdir(parents=True, exist_ok=True)
        digests = {}
        krew_store_bin: Path | None = None
        plugin_lines = "\n".join(sorted(ki.pins["plugins"]))
        for name, spec in ki.pins["plugins"].items():
            art_sha = spec["artifacts"][ki.platform]["sha256"]
            (receipts / f"{name}.yaml").write_text(
                f"spec:\n  version: {spec['version']}\n  platforms:\n  - sha256: {art_sha}\nstatus:\n  source:\n    name: default\n",
                encoding="utf-8",
            )
            pdir = ki.root / "store" / name / spec["version"]
            pdir.mkdir(parents=True, exist_ok=True)
            pbin = pdir / spec["bin"]
            if name == "krew":
                pbin.write_text(
                    f"#!/bin/sh\necho \"verified-krew $*\" >> {verified_log}\nprintf '%s\\n' '{plugin_lines}'\n",
                    encoding="utf-8",
                )
                krew_store_bin = pbin
            else:
                pbin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            pbin.chmod(0o755)
            link = ki.bin_dir / spec["bin"]
            link.symlink_to(pbin)
            digests[spec["bin"]] = sha256_file(pbin)
        expect(krew_store_bin is not None, "missing krew store bin in self-test")
        krew_sha = sha256_file(krew_store_bin)
        ki.pins["plugins"]["krew"]["artifacts"][ki.platform]["bootstrap_sha256"] = krew_sha
        (ki.root / KrewInstall.MARKER).write_text(json.dumps(digests, sort_keys=True), encoding="utf-8")

        # Place decoy `kubectl-krew-list` / `kubectl-krew-install` executables on BOTH
        # earliest PATH directories.
        for d in (ki.bin_dir, fake_kubectl_dir):
            for sub in ("list", "install"):
                decoy = d / f"kubectl-krew-{sub}"
                decoy.write_text(
                    f"#!/bin/sh\necho decoy-{sub} >> {decoy_sentinel}\nprintf '%s\\n' '{plugin_lines}'\n", encoding="utf-8"
                )
                decoy.chmod(0o755)

        expect(ki._verify(record=False) is True, "_verify failed with decoy kubectl-krew-list on PATH")
        expect(
            verified_log.is_file() and verified_log.read_text(encoding="utf-8").splitlines() == ["verified-krew list"],
            "verified kubectl-krew did not run `list`",
        )
        expect(not decoy_sentinel.exists(), "decoy kubectl-krew-list on PATH preempted verified kubectl-krew!")
        expect(not kubectl_sentinel.exists(), "kubectl was invoked instead of direct verified kubectl-krew!")

        # The fresh-install call site: same guarantee for `install`.
        with contextlib.redirect_stdout(io.StringIO()):
            ki._install_plugins()
        expect(
            verified_log.read_text(encoding="utf-8").splitlines()
            == ["verified-krew list", "verified-krew install --no-update-index " + " ".join(PLUGIN_ORDER)],
            f"verified kubectl-krew did not run the plugin install: {verified_log.read_text(encoding='utf-8')!r}",
        )
        expect(not decoy_sentinel.exists(), "decoy kubectl-krew-install on PATH preempted verified kubectl-krew!")
        expect(not kubectl_sentinel.exists(), "kubectl was invoked for the plugin install instead of verified kubectl-krew!")


class _RecordingReference:
    """Loopback HTTP server standing in for an external reference API server in
    `--self-test`. It records the method and path of EVERY request it receives, answers the
    `system:controller:*` RBAC lists from the golden, serves the objects in `fixtures` (what
    this "cluster" was pre-seeded with) as JSON, answers 404 for one configurable resource,
    and accepts every write (2xx) so a mutation can never hide behind a failure."""

    RBAC_LIST = "/apis/rbac.authorization.k8s.io/v1/"

    def __init__(
        self,
        controller_rbac: list[dict],
        *,
        missing_resource: str | None = None,
        fixtures: list[dict] | None = None,
    ) -> None:
        import http.server
        import threading

        self.requests: list[tuple[str, str]] = []
        seeded = {
            (o["metadata"].get("namespace") or "_cluster", RBAC_FIXTURE_RESOURCES[o["kind"]], o["metadata"]["name"]): o
            for o in fixtures or []
        }
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                outer.requests.append((self.command, self.path))
                status, body = 200, b"{}"
                parts = self.path.strip("/").split("/")
                if self.command != "GET":
                    status = 201
                elif self.path.startswith(outer.RBAC_LIST) and parts[-1] in ("clusterroles", "clusterrolebindings"):
                    kind = "ClusterRole" if parts[-1] == "clusterroles" else "ClusterRoleBinding"
                    body = json.dumps({"items": [o for o in controller_rbac if o["kind"] == kind]}).encode()
                elif missing_resource is not None and len(parts) >= 2 and parts[-2] == missing_resource:
                    status, body = 404, b'{"reason":"NotFound"}'
                elif parts[0] == "emulated" and tuple(parts[1:]) in seeded:
                    body = json.dumps(seeded[tuple(parts[1:])]).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

            def log_message(self, *_args) -> None:  # keep --self-test output clean
                pass

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_RecordingReference":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)

    def send(self, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
        """One real HTTP request to the recording server (the emulated client side)."""
        import http.client

        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body or None)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def methods(self) -> list[str]:
        return sorted({m for m, _ in self.requests})


def _emulated_reference_kubectl(ref: _RecordingReference, args: tuple[str, ...]) -> tuple[int, str, str] | None:
    """What a kubectl invocation against the reference puts on the wire, as real HTTP
    requests to the recording server: `get` is a GET whose stdout is the body the server
    answered (the object as that "cluster" holds it); `who-can` first POSTs the
    SelfSubjectAccessReview of its permission check (proven against the real plugin by the
    live `external-reference-read-only` check); every other command is a write (POST).
    Returns `(rc, stdout, stderr)`, or None when the caller supplies the output."""
    if args[0] == "get" and args[1] in ("clusterroles", "clusterrolebindings"):
        _, body = ref.send("GET", ref.RBAC_LIST + args[1])
        return 0, body.decode("utf-8"), ""
    if args[0] == "get":
        ns = args[args.index("-n") + 1] if "-n" in args else "_cluster"
        status, body = ref.send("GET", f"/emulated/{ns}/{args[1]}/{args[2]}")
        if status == 404:
            return 1, "", f'Error from server (NotFound): {args[1]} "{args[2]}" not found\n'
        return 0, body.decode("utf-8"), ""
    if args[0] == "who-can":
        ref.send("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", b"{}")
        ref.send("GET", ref.RBAC_LIST + "clusterrolebindings")
        return None
    ref.send("POST", f"/emulated/write/{args[0]}", b"{}")
    return 0, "{}\n", ""


def _mock_who_can_gate(
    tdp: Path,
    golden: dict,
    name: str,
    *,
    reference: Path | None = None,
    reference_owned: bool = False,
    ref_server: _RecordingReference | None = None,
    tamper=None,
) -> tuple["Gate", list[tuple[tuple[str, ...], Path | None]]]:
    """A `Gate` whose `kubectl` / `kubectl_bytes` are replaced by a recorder that answers
    from the upstream golden (RustKube side and, when `reference` is set, the reference
    side). Reference-side calls are additionally turned into real HTTP requests against
    `ref_server` (see `_emulated_reference_kubectl`), so a test can assert on the methods
    that reached the reference rather than on command names.

    `tamper(query_args, want_json, stdout)` rewrites RustKube-side `who-can` stdout. Every
    call is recorded as `(args, kubeconfig)`."""
    srv = HarnessServer(tdp / "bin", tdp, SignalGuard())
    krew = KrewInstall(json.loads(PINS_FILE.read_text(encoding="utf-8")), tdp / "c", tdp / "kubectl", tdp)
    gate = Gate(srv, tdp / "kubectl", "v1.37.3", krew, tdp / name, reference_kubeconfig=reference, reference_owned=reference_owned)
    recorded: list[tuple[tuple[str, ...], Path | None]] = []
    controller_rbac = golden["upstream_controller_rbac"]

    def done(args: tuple[str, ...], rc: int, out: str, err: str = "") -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(["kubectl", *args], rc, out, err)

    def who_can(args: tuple[str, ...], *, own: bool) -> subprocess.CompletedProcess[str]:
        query = list(args[1:])
        want_json = query[-2:] == ["-o", "json"]
        if want_json:
            query = query[:-2]
        for c in golden["cases"].values():
            if c["args"] == query:
                out = c["raw_json_stdout"] if want_json else c["raw_stdout"]
                err = c["raw_json_stderr"] if want_json else c["raw_stderr"]
                if own and tamper is not None:
                    out = tamper(query, want_json, out)
                return done(args, c["returncode"], out, err)
        for e in golden["errors"].values():
            if e["args"] == query:
                return done(args, e["returncode"], e["raw_stdout"], e["raw_stderr"])
        raise AssertionError(f"unexpected mocked who-can query {args!r}")

    def fake_kubectl(*args: str, stdin=None, kubeconfig=None, env=None, timeout=60):
        recorded.append((args, kubeconfig))
        if kubeconfig is not None and ref_server is not None:
            answered = _emulated_reference_kubectl(ref_server, args)
            if answered is not None:
                return done(args, *answered)
        if args[0] == "who-can":
            return who_can(args, own=kubeconfig is None)
        if kubeconfig is not None:
            if args[0] == "get" and args[1] in ("clusterroles", "clusterrolebindings"):
                kind = "ClusterRole" if args[1] == "clusterroles" else "ClusterRoleBinding"
                return done(args, 0, json.dumps({"items": [o for o in controller_rbac if o["kind"] == kind]}))
            return done(args, 0, "{}\n")
        if args[0] == "create" and isinstance(stdin, dict):
            spec = stdin.get("spec", {})
            if stdin.get("kind") == "SelfSubjectAccessReview":
                return done(args, 0, json.dumps({"status": {"allowed": spec["resourceAttributes"]["resource"] == "roles"}}))
            if stdin.get("kind") == "SubjectAccessReview":
                ra = spec.get("resourceAttributes", {})
                grants = {"alice": ra.get("resource") == "pods", "carol": ra.get("name") == "app-config", "dana": ra.get("subresource") == "scale"}
                allowed = grants.get(spec["user"], spec["user"] not in ("eve", "frank", "grace"))
                return done(args, 0, json.dumps({"status": {"allowed": allowed}}))
        return done(args, 0, "{}\n")

    def fake_kubectl_bytes(*args: str, kubeconfig=None, timeout=60) -> subprocess.CompletedProcess[bytes]:
        res = fake_kubectl(*args, kubeconfig=kubeconfig, timeout=timeout)
        return subprocess.CompletedProcess(res.args, res.returncode, res.stdout.encode("utf-8"), res.stderr.encode("utf-8"))

    gate.kubectl = fake_kubectl  # type: ignore[method-assign]
    gate.kubectl_bytes = fake_kubectl_bytes  # type: ignore[method-assign]
    return gate, recorded


def _self_test_who_can_raw_unfiltered() -> None:
    """R3 P1-3 regression: the who-can comparison is RAW. A RustKube output that differs
    from the upstream golden by a single built-in `system:*` ClusterRoleBinding row (text)
    or entry (`-o json`) MUST fail; the old `system:*` filtering accepted both."""
    golden = json.loads(GOLDEN_WHO_CAN_FILE.read_text(encoding="utf-8"))
    case = golden["cases"]["get-pods"]
    victim = "system:controller:deployment-controller"
    seeded = {o["metadata"]["name"] for o in golden["upstream_controller_rbac"] if o["kind"] == "ClusterRoleBinding"}
    for cid, c in golden["cases"].items():
        for crb in c["raw_json"].get("clusterRoleBindings", []):
            if crb["name"].startswith("system:controller:"):
                expect(crb["name"] in seeded, f"golden {cid} lists {crb['name']} but upstream_controller_rbac does not seed it")
    expect(victim in seeded and f"\n{victim} " in case["raw_stdout"], "golden get-pods is not unfiltered")

    def drop_text_row(query: list[str], want_json: bool, out: str) -> str:
        if want_json or query != case["args"]:
            return out
        return "".join(ln for ln in out.splitlines(keepends=True) if not ln.startswith(victim + " "))

    def drop_json_entry(query: list[str], want_json: bool, out: str) -> str:
        if not want_json or query != case["args"]:
            return out
        obj = json.loads(out)
        obj["clusterRoleBindings"] = [b for b in obj["clusterRoleBindings"] if b["name"] != victim]
        return json.dumps(obj, indent=4) + "\n"

    with tempfile.TemporaryDirectory(prefix="rk-who-can-raw-") as td:
        tdp = Path(td)
        gate, _ = _mock_who_can_gate(tdp, golden, "clean")
        expect("0 filtered rows" in gate.test_who_can(), "untampered golden replay did not pass")
        for label, tamper, needle in (
            ("text", drop_text_row, "raw stdout mismatch"),
            ("json", drop_json_entry, "-o json"),
        ):
            gate, _ = _mock_who_can_gate(tdp, golden, label, tamper=tamper)
            msg = ""
            try:
                gate.test_who_can()
            except AssertionError as exc:
                msg = str(exc)
            expect(
                "who-can get-pods" in msg and needle in msg,
                f"dropping one system:* {label} row from RustKube's who-can output was not rejected: {msg[:200]!r}",
            )


def _self_test_who_can_byte_exact_through_command_runner() -> None:
    """R4 P0-5 regression: the who-can comparison is byte-exact THROUGH THE REAL COMMAND
    RUNNER. A fake `kubectl` executable on disk replays the upstream golden; when the only
    difference is CRLF instead of LF line endings (stdout, `-o json` stdout, or an error's
    stderr) the gate MUST report a mismatch. A `text=True` pipe translates `\r\n` to `\n`
    before the comparison and accepted all three."""
    import shlex

    golden = json.loads(GOLDEN_WHO_CAN_FILE.read_text(encoding="utf-8"))
    case = golden["cases"]["get-nonresource"]
    err_case = golden["errors"]["unknown-namespace"]
    up_ver = golden["upstream"]["server_version"]["gitVersion"]
    expect("\n" in case["raw_stdout"] and "\n" in case["raw_json_stdout"] and "\n" in err_case["raw_stderr"], "golden has no newlines")

    with tempfile.TemporaryDirectory(prefix="rk-who-can-bytes-") as td:
        tdp = Path(td)
        env = {"PATH": "/usr/bin:/bin"}
        # The runner itself: exact bytes on both streams, and the timeout contract.
        rc, out, err = run_in_group_bytes(["/bin/sh", "-c", r"printf 'a\r\nb\rc\n'; printf 'e\r\n' >&2; exit 3"], b"", 10, env, tdp)
        expect((rc, out, err) == (3, b"a\r\nb\rc\n", b"e\r\n"), f"run_in_group_bytes altered the output: {(rc, out, err)!r}")
        rc, out, err = run_in_group_bytes(["/bin/sh", "-c", "cat; exec sleep 30"], b"in\r\n", 0.5, env, tdp)
        expect((rc, out) == (None, b"in\r\n"), f"run_in_group_bytes timeout contract: {(rc, out, err)!r}")

        def crlf(text: str) -> bytes:
            return golden_bytes(text).replace(b"\n", b"\r\n")

        def run_gate(label: str, *, text_out: bytes, json_out: bytes, err_err: bytes) -> str:
            """Drive `_who_can_case` + `_who_can_error_case` with the REAL `Gate.kubectl` /
            `Gate.kubectl_bytes` runners against an on-disk fake kubectl; return the
            failure message ("" when the gate accepted the output)."""
            work = tdp / label
            replies = work / "replies"
            replies.mkdir(parents=True)
            files = {
                "text.out": text_out,
                "text.err": golden_bytes(case["raw_stderr"]),
                "json.out": json_out,
                "json.err": golden_bytes(case["raw_json_stderr"]),
                "err.out": golden_bytes(err_case["raw_stdout"]),
                "err.err": err_err,
            }
            for fname, data in files.items():
                (replies / fname).write_bytes(data)
            q = shlex.quote
            text_q, json_q, err_q = (" ".join(a) for a in (case["args"], [*case["args"], "-o", "json"], err_case["args"]))
            fake = work / "kubectl"
            fake.write_text(
                "#!/bin/sh\n"
                f"d={q(str(replies))}\n"
                'if [ "$1" = who-can ]; then\n'
                "  shift\n"
                '  case "$*" in\n'
                f'    {q(text_q)}) cat "$d/text.out"; cat "$d/text.err" >&2; exit {case["returncode"]};;\n'
                f'    {q(json_q)}) cat "$d/json.out"; cat "$d/json.err" >&2; exit {case["returncode"]};;\n'
                f'    {q(err_q)}) cat "$d/err.out"; cat "$d/err.err" >&2; exit {err_case["returncode"]};;\n'
                "  esac\n"
                'elif [ "$1" = create ]; then\n'
                # SubjectAccessReview: the decoy user is denied, the listed group allowed.
                """  if grep -q '"alice"'; then echo '{"status": {"allowed": false}}'; else echo '{"status": {"allowed": true}}'; fi\n"""
                "  exit 0\n"
                "fi\n"
                'echo "unexpected fake kubectl call: $*" >&2\n'
                "exit 97\n",
                encoding="utf-8",
            )
            fake.chmod(0o755)
            srv = HarnessServer(work / "bin", work, SignalGuard())
            krew = KrewInstall(json.loads(PINS_FILE.read_text(encoding="utf-8")), work / "c", fake, work)
            gate = Gate(srv, fake, "v1.37.3", krew, work)
            try:
                checked = gate._who_can_case(
                    "get-nonresource",
                    case,
                    ns="",
                    attrs={"verb": "get", "non_resource_url": "/krew-probe"},
                    decoys=[{"kind": "User", "name": "alice"}],
                    sar_cache={},
                )
                expect(checked == 1, f"{label}: expected 1 listed subject, got {checked}")
                gate._who_can_error_case("unknown-namespace", err_case, up_ver)
            except AssertionError as exc:
                return str(exc)
            return ""

        lf = {
            "text_out": golden_bytes(case["raw_stdout"]),
            "json_out": golden_bytes(case["raw_json_stdout"]),
            "err_err": golden_bytes(err_case["raw_stderr"]),
        }
        expect(run_gate("lf", **lf) == "", "byte-identical golden replay through the real runner did not pass")
        for label, override, needle in (
            ("crlf-stdout", {"text_out": crlf(case["raw_stdout"])}, "raw stdout mismatch vs upstream golden"),
            ("crlf-json", {"json_out": crlf(case["raw_json_stdout"])}, "-o json raw stdout mismatch vs upstream golden"),
            ("crlf-stderr", {"err_err": crlf(err_case["raw_stderr"])}, "who-can unknown-namespace error mismatch"),
        ):
            msg = run_gate(label, **{**lf, **override})
            expect(
                needle in msg,
                f"who-can output differing from the golden only by CRLF line endings ({label}) was not rejected: {msg[:200]!r}",
            )


def _self_test_reference_kubeconfig_readonly() -> None:
    """R3 P1-5 / R4 P1-6 regression: an external `--reference-kubeconfig` is strictly
    read-only AT THE HTTP LEVEL. A recording server stands in for it and every reference
    call is put on the wire as real kubectl / the real who-can plugin would send it (who-can
    POSTs a SelfSubjectAccessReview). The server must see GET requests only, both when the
    fixtures are pre-seeded and when one is missing; the who-can comparison is reserved for
    the disposable `--live-reference`, where the same recorder does see the POSTs."""
    golden = json.loads(GOLDEN_WHO_CAN_FILE.read_text(encoding="utf-8"))
    controller_rbac = golden["upstream_controller_rbac"]
    with tempfile.TemporaryDirectory(prefix="rk-ref-ro-") as td:
        tdp = Path(td)
        fake_ref = tdp / "ext-ref.kubeconfig"
        fake_ref.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")

        def ref_verbs(recorded: list[tuple[tuple[str, ...], Path | None]]) -> list[str]:
            return [a[0] for a, kc in recorded if kc is not None]

        fixtures = Gate._rbac_fixture_objects("krew-rbac", "krew-rbac-other")

        # 1. Pre-seeded external cluster: only GET requests reach it, no plugin runs on it.
        with _RecordingReference(controller_rbac, fixtures=fixtures) as ref:
            gate, recorded = _mock_who_can_gate(tdp, golden, "ok", reference=fake_ref, ref_server=ref)
            detail = gate.test_who_can()
            expect(len(ref.requests) > 20, f"external reference fixtures were not checked: {len(ref.requests)} requests")
            expect(
                ref.methods() == ["GET"],
                "non-GET HTTP request sent to an external --reference-kubeconfig: "
                f"{sorted({(m, p) for m, p in ref.requests if m != 'GET'})[:5]!r}",
            )
            expect(set(ref_verbs(recorded)) == {"get"}, f"non-`get` command on --reference-kubeconfig: {sorted(set(ref_verbs(recorded)))!r}")
            expect("read-only --reference-kubeconfig fixtures (GET/LIST only" in detail, f"reference check not reported: {detail!r}")

        # 2. A fixture object is missing: clean failure, still GET only.
        with _RecordingReference(controller_rbac, missing_resource="clusterrolebinding", fixtures=fixtures) as ref:
            gate, recorded = _mock_who_can_gate(tdp, golden, "missing", reference=fake_ref, ref_server=ref)
            msg = ""
            try:
                gate.test_who_can()
            except AssertionError as exc:
                msg = str(exc)
            expect("read-only and missing pre-seeded ClusterRoleBinding" in msg, f"missing reference fixture not reported: {msg[:200]!r}")
            expect(ref.requests and ref.methods() == ["GET"], f"write issued for a missing reference fixture: {ref.methods()!r}")
            expect(set(ref_verbs(recorded)) == {"get"}, f"write issued for a missing reference fixture: {ref_verbs(recorded)!r}")

        # 3. The seeding helper itself refuses an external reference before any request.
        with _RecordingReference(controller_rbac) as ref:
            gate, recorded = _mock_who_can_gate(tdp, golden, "guard", reference=fake_ref, ref_server=ref)
            refused = False
            try:
                gate._seed_rbac("krew-rbac", "krew-rbac-other", kubeconfig=fake_ref)
            except AssertionError:
                refused = True
            expect(refused and not recorded and not ref.requests, f"_seed_rbac wrote to an external reference: {recorded!r} {ref.requests!r}")

        # 4. The disposable --live-reference (owned) is where fixtures are seeded and the
        #    plugin is diffed: the same recorder sees those writes, so (1) is not blind.
        with _RecordingReference(controller_rbac) as ref:
            gate, recorded = _mock_who_can_gate(tdp, golden, "owned", reference=fake_ref, reference_owned=True, ref_server=ref)
            detail = gate.test_who_can()
            verbs = ref_verbs(recorded)
            expect(verbs.count("who-can") == 18, f"expected 8 text + 8 json + 2 error live-reference diffs, got {verbs.count('who-can')}")
            expect(verbs.count("create") == 1, f"live reference fixtures not seeded exactly once: {verbs!r}")
            posts = [p for m, p in ref.requests if m == "POST"]
            expect(
                sum("/selfsubjectaccessreviews" in p for p in posts) == 18 and "/emulated/write/create" in posts,
                f"recorder missed the live-reference writes: {sorted(set(posts))!r}",
            )
            expect("disposable --live-reference" in detail, f"live reference diff not reported: {detail!r}")

    # 5. The live check's assertion helper rejects a write, a non-`get` command and silence.
    for bad in (
        [("GET", "/api/v1/namespaces/x", "get"), ("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", "get")],
        [("GET", "/api/v1/namespaces/x", "who-can")],
        [],
    ):
        rejected = False
        try:
            Gate.assert_read_only_requests(bad)
        except AssertionError:
            rejected = True
        expect(rejected, f"assert_read_only_requests accepted {bad!r}")
    Gate.assert_read_only_requests([("GET", "/api/v1/namespaces/x?timeout=32s", "get")])


def _self_test_reference_fixture_content() -> None:
    """R5 P1-6 regression: the read-only check of an external `--reference-kubeconfig`
    compares what the fixtures GRANT, not just that objects with their names exist.

    The recording server plays an external cluster whose fixtures were pre-seeded with one
    deliberate difference that keeps every name intact. Checking with `kubectl get -o name`
    reported such a cluster as verified. Each case must fail, name the object and the
    differing field, and still send nothing but GETs. Differences that grant exactly the
    same access (order of verbs/subjects, defaulted `apiGroup`s, server-added metadata)
    must be accepted, so the comparison is exact without being brittle."""
    golden = json.loads(GOLDEN_WHO_CAN_FILE.read_text(encoding="utf-8"))
    controller_rbac = golden["upstream_controller_rbac"]
    ns, other = "krew-rbac", "krew-rbac-other"

    def seeded(mutate) -> list[dict]:
        objs = json.loads(json.dumps(Gate._rbac_fixture_objects(ns, other)))
        mutate({(o["kind"], o["metadata"].get("namespace", ""), o["metadata"]["name"]): o for o in objs})
        return objs

    def subject_renamed(by_key: dict) -> None:
        # The reviewer's case: same RoleBinding name, subject `alice` replaced by `mallory`.
        by_key[("RoleBinding", ns, "alice-reads")]["subjects"][0]["name"] = "mallory"

    def subject_added(by_key: dict) -> None:
        by_key[("ClusterRoleBinding", "", "krew-auditor")]["subjects"].append(
            {"kind": "User", "apiGroup": RBAC_GROUP, "name": "mallory"}
        )

    def rule_widened(by_key: dict) -> None:
        by_key[("Role", ns, "pod-reader")]["rules"][0]["verbs"].append("delete")

    def rule_resource_names_dropped(by_key: dict) -> None:
        del by_key[("Role", ns, "cm-app-config")]["rules"][0]["resourceNames"]

    def role_ref_retargeted(by_key: dict) -> None:
        by_key[("RoleBinding", ns, "dana-scale")]["roleRef"]["name"] = "krew-secret-admin"

    def sa_subject_other_namespace(by_key: dict) -> None:
        by_key[("ClusterRoleBinding", "", "krew-bot-secrets")]["subjects"][0]["namespace"] = other

    def equivalent(by_key: dict) -> None:
        # Same grants, different spelling: none of this may be reported.
        by_key[("Role", ns, "pod-reader")]["rules"][0]["verbs"].reverse()
        by_key[("RoleBinding", ns, "alice-reads")]["subjects"].reverse()
        by_key[("ClusterRoleBinding", "", "krew-bot-secrets")]["subjects"][0]["apiGroup"] = ""
        for subj in by_key[("RoleBinding", ns, "carol-app-config")]["subjects"]:
            del subj["apiGroup"]  # a User subject defaults to the rbac.authorization.k8s.io group
        for obj in by_key.values():
            obj["metadata"].update({"uid": "0000", "resourceVersion": "7", "creationTimestamp": "2026-01-01T00:00:00Z"})

    negatives = (
        ("same-name RoleBinding, subject alice -> mallory", subject_renamed, "RoleBinding krew-rbac/alice-reads", "subjects"),
        ("extra subject on a ClusterRoleBinding", subject_added, "ClusterRoleBinding krew-auditor", "subjects"),
        ("extra verb in a Role rule", rule_widened, "Role krew-rbac/pod-reader", "rules"),
        ("resourceNames scope dropped from a rule", rule_resource_names_dropped, "Role krew-rbac/cm-app-config", "rules"),
        ("roleRef pointing at another role", role_ref_retargeted, "RoleBinding krew-rbac/dana-scale", "roleRef"),
        ("ServiceAccount subject in another namespace", sa_subject_other_namespace, "ClusterRoleBinding krew-bot-secrets", "subjects"),
    )
    with tempfile.TemporaryDirectory(prefix="rk-ref-content-") as td:
        tdp = Path(td)
        fake_ref = tdp / "ext-ref.kubeconfig"
        fake_ref.write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
        for label, mutate, where, field in negatives:
            with _RecordingReference(controller_rbac, fixtures=seeded(mutate)) as ref:
                gate, _ = _mock_who_can_gate(tdp, golden, "tampered", reference=fake_ref, ref_server=ref)
                msg = ""
                try:
                    gate.test_who_can()
                except AssertionError as exc:
                    msg = str(exc)
                expect(
                    f"{where} exists but differs from the gate's fixture in ['{field}']" in msg,
                    f"external reference with {label} was accepted as verified fixtures: {msg[:300]!r}",
                )
                expect(ref.methods() == ["GET"], f"{label}: non-GET request sent while verifying: {ref.methods()!r}")
        with _RecordingReference(controller_rbac, fixtures=seeded(equivalent)) as ref:
            gate, _ = _mock_who_can_gate(tdp, golden, "equivalent", reference=fake_ref, ref_server=ref)
            detail = gate.test_who_can()
            expect("rules, roleRef and subjects compared" in detail, f"content comparison not reported: {detail!r}")
            expect(ref.methods() == ["GET"], f"non-GET request sent while verifying: {ref.methods()!r}")


def _self_test_live_reference_requires_sandbox() -> None:
    """`--live-reference` starts etcd + kube-apiserver on loopback, so it honours the skew
    harness guard (`SKEW_HARNESS_SANDBOX=1`) instead of overriding it, and it is mutually
    exclusive with an external `--reference-kubeconfig`."""

    def rejected(argv: list[str]) -> bool:
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                parse_args(argv)
        except SystemExit:
            return True
        return False

    prev = os.environ.pop("SKEW_HARNESS_SANDBOX", None)
    try:
        expect(rejected(["--harness-bin", "h", "--live-reference"]), "--live-reference accepted outside a sandbox")
        os.environ["SKEW_HARNESS_SANDBOX"] = "1"
        expect(not rejected(["--harness-bin", "h", "--live-reference"]), "--live-reference rejected inside a sandbox")
        expect(
            rejected(["--harness-bin", "h", "--live-reference", "--reference-kubeconfig", "ref"]),
            "--live-reference and --reference-kubeconfig accepted together",
        )
    finally:
        if prev is None:
            os.environ.pop("SKEW_HARNESS_SANDBOX", None)
        else:
            os.environ["SKEW_HARNESS_SANDBOX"] = prev


def _self_test_harness_interrupt_cleanup() -> None:
    """P2-2 regression: Interrupted (BaseException) during graceful shutdown still calls _kill()."""
    with tempfile.TemporaryDirectory(prefix="rk-harness-selftest-") as td:
        tdp = Path(td)
        guard = SignalGuard()
        srv = HarnessServer(tdp / "bin", tdp, guard)
        killed = []

        class DummyProc:
            def poll(self):
                return None

        srv.proc = DummyProc()  # type: ignore[assignment]
        srv.admin_url = "http://127.0.0.1:1"
        srv._graceful_shutdown = lambda _proc: (_ for _ in ()).throw(Interrupted(signal.SIGINT))  # type: ignore[method-assign]
        srv._kill = lambda: killed.append(True)  # type: ignore[method-assign]
        caught = False
        try:
            srv.__exit__(None, None, None)
        except Interrupted:
            caught = True
        expect(caught, "Interrupted was swallowed by HarnessServer.__exit__")
        expect(killed == [True], f"HarnessServer._kill() not called on Interrupted: {killed!r}")


def _self_test_parse_args_absolute() -> None:
    """P2-3 regression: relative --cache-dir and --kubectl-cache-dir resolve immediately."""
    args = parse_args(
        [
            "--harness-bin",
            "rel/harness",
            "--cache-dir",
            "rel/krew-cache",
            "--kubectl-cache-dir",
            "rel/kubectl-cache",
            "--reference-kubeconfig",
            "rel/ref.kubeconfig",
        ]
    )
    expect(args.cache_dir.is_absolute() and args.cache_dir == Path("rel/krew-cache").resolve(), repr(args.cache_dir))
    expect(
        args.kubectl_cache_dir.is_absolute() and args.kubectl_cache_dir == Path("rel/kubectl-cache").resolve(),
        repr(args.kubectl_cache_dir),
    )
    expect(args.harness_bin.is_absolute() and args.harness_bin == Path("rel/harness").resolve(), repr(args.harness_bin))
    expect(
        args.reference_kubeconfig.is_absolute() and args.reference_kubeconfig == Path("rel/ref.kubeconfig").resolve(),
        repr(args.reference_kubeconfig),
    )


# ---------------------------------------------------------------------------------
# Pinned krew + plugin installation
# ---------------------------------------------------------------------------------


def default_cache_dir() -> Path:
    env = os.environ.get("KREW_PLUGINS_CACHE")
    if env:
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "rustkube" / "kubectl-krew-plugins"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_verified(url: str, sha256: str, cache: Path) -> Path:
    """Content-addressed archive cache (`<cache>/archives/<sha256>/<basename>`) for the
    krew bootstrap tarball, re-verified against the pin on every use."""
    dest = cache / "archives" / sha256 / url.rsplit("/", 1)[-1]
    if dest.is_file() and sha256_file(dest) == sha256:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="krew-dl-", dir=dest.parent) as td:
        tmp = Path(td) / "archive"
        print(f"  downloading {url}", flush=True)
        req = urllib.request.Request(url, headers={"User-Agent": "rustkube-kubectl-krew-plugins"})
        with urllib.request.urlopen(req, timeout=300) as resp, open(tmp, "wb") as out:
            shutil.copyfileobj(resp, out, 1 << 20)
        got = sha256_file(tmp)
        if got != sha256:
            raise SystemExit(f"SHA256 mismatch for {url}: expected {sha256}, got {got}")
        os.replace(tmp, dest)
    return dest


def _git(args: list[str], cwd: Path) -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=300)
    if res.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed in {cwd}: {res.stderr.strip()}")
    return res.stdout.strip()


def _index_ok(path: Path, url: str, commit: str) -> bool:
    if not (path / ".git").is_dir():
        return False
    try:
        return (
            _git(["rev-parse", "HEAD"], path) == commit
            and _git(["status", "--porcelain"], path) == ""
            and _git(["remote", "get-url", "origin"], path) == url
            and _git(["symbolic-ref", "--short", "HEAD"], path) == "master"
        )
    except SystemExit:
        return False


def ensure_index(cache: Path, url: str, commit: str) -> Path:
    """krew-index checkout at exactly `commit` (branch `master`, `origin` = `url`, the
    layout krew expects for its `default` index)."""
    dest = cache / "krew-index" / commit
    if _index_ok(dest, url, commit):
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(dest, ignore_errors=True)
    tmp = Path(tempfile.mkdtemp(prefix="index-", dir=dest.parent))
    try:
        print(f"  fetching krew-index {commit} <- {url}", flush=True)
        _git(["init", "-q", "."], tmp)
        _git(["remote", "add", "origin", url], tmp)
        _git(["fetch", "-q", "--depth", "1", "origin", commit], tmp)
        _git(["checkout", "-q", "-B", "master", "FETCH_HEAD"], tmp)
        if not _index_ok(tmp, url, commit):
            raise SystemExit(f"krew-index checkout at {commit} failed verification")
        os.replace(tmp, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return dest


class KrewInstall:
    """Isolated, cached `KREW_ROOT` populated by real krew from the pinned index.

    Built once per pin set at `<cache>/krew-root/<commit>-<pins digest>` (krew's bin
    symlinks are absolute, so it is built in place under an exclusive `flock`): the
    pinned krew binary bootstraps itself (`krew install --no-update-index krew`) and
    then `kubectl krew install --no-update-index ctx ns tree neat who-can view-secret
    stern` installs every plugin from the pinned index (krew verifies each archive's
    SHA256 against the manifest). Every run re-verifies the cached root (index commit,
    `kubectl krew list`, receipts' versions + SHA256s, and the SHA256 of every installed
    plugin binary recorded at install time) and rebuilds it on any mismatch."""

    MARKER = ".rk-verified.json"

    def __init__(self, pins: dict, cache: Path, kubectl: Path, workdir: Path) -> None:
        self.pins = pins
        self.cache = Path(cache).resolve()
        self.kubectl = Path(kubectl).resolve()
        self.platform = skew_install.host_platform()
        digest = hashlib.sha256(
            json.dumps({"index": pins["krew_index"], "plugins": pins["plugins"]}, sort_keys=True).encode()
        ).hexdigest()[:16]
        self.root = self.cache / "krew-root" / f"{pins['krew_index']['commit'][:12]}-{digest}-{self.platform.replace('/', '_')}"
        self.bin_dir = self.root / "bin"
        self.home = Path(workdir).resolve() / "krew-home"
        self.versions: dict[str, str] = {}
        self.reused = False

    def env(self) -> dict[str, str]:
        self.home.mkdir(parents=True, exist_ok=True)
        return {
            "PATH": f"{self.bin_dir}:{self.kubectl.parent}:/usr/bin:/bin",
            "HOME": str(self.home),
            "LANG": "C.UTF-8",
            "KREW_ROOT": str(self.root),
            "KREW_NO_UPGRADE_CHECK": "1",
        }

    def _run(self, cmd: list[str], context: str) -> subprocess.CompletedProcess[str]:
        rc, out, err = run_in_group(cmd, "", 600, self.env(), self.home)
        res = subprocess.CompletedProcess(cmd, 124 if rc is None else rc, out, err)
        expect_ok(res, context)
        return res

    def _expected_krew_sha256(self) -> str:
        krew_art = self.pins["plugins"]["krew"]["artifacts"][self.platform]
        pinned = krew_art.get("bootstrap_sha256")
        if pinned:
            return str(pinned)
        archive = fetch_verified(krew_art["url"], krew_art["sha256"], self.cache)
        with tarfile.open(archive, "r:gz") as tf:
            member = tf.getmember(krew_art["bootstrap_member"])
            expect(member.isfile(), f"{krew_art['bootstrap_member']} is not a regular file")
            src = tf.extractfile(member)
            expect(src is not None, "unreadable krew bootstrap member")
            h = hashlib.sha256()
            for chunk in iter(lambda: src.read(1 << 20), b""):
                h.update(chunk)
            return h.hexdigest()

    def _verify_krew_bin(self) -> tuple[Path, str]:
        """Verify cached `kubectl-krew` exists inside `KREW_ROOT`, resolves safely inside
        `KREW_ROOT/store`, and matches the pinned verified bootstrap SHA-256 BEFORE any
        execution. Returns `(verified_absolute_path, sha256)`."""
        root_resolved = self.root.resolve(strict=True)
        bin_resolved = self.bin_dir.resolve(strict=True)
        expect(root_resolved in bin_resolved.parents, f"krew bin dir {self.bin_dir} escapes KREW_ROOT {root_resolved}")
        store = (self.root / "store").resolve(strict=True)
        expect(root_resolved in store.parents, f"krew store {store} escapes KREW_ROOT {root_resolved}")
        krew_spec = self.pins["plugins"]["krew"]
        link = self.bin_dir / krew_spec["bin"]
        expect(link.is_symlink(), f"krew bin {link} is not a symlink")
        target = link.resolve(strict=True)
        expect(target.is_file(), f"krew bin {link} -> {target} is not a regular file")
        expect(
            store in target.parents and root_resolved in target.parents,
            f"krew bin {link} escapes KREW_ROOT/store: {target}",
        )
        expect(
            f"/krew/{krew_spec['version']}/" in str(target),
            f"{link} -> {target} is not krew {krew_spec['version']}",
        )
        got = sha256_file(target)
        want = self._expected_krew_sha256()
        expect(got == want, f"cached kubectl-krew SHA-256 mismatch: {got} != {want}")
        return target, got

    def _bin_digests(self) -> dict[str, str]:
        out = {}
        root_resolved = self.root.resolve(strict=True)
        bin_resolved = self.bin_dir.resolve(strict=True)
        expect(root_resolved in bin_resolved.parents, f"krew bin dir {self.bin_dir} escapes KREW_ROOT {root_resolved}")
        store = (self.root / "store").resolve(strict=True)
        expect(root_resolved in store.parents, f"krew store {store} escapes KREW_ROOT {root_resolved}")
        for name, spec in self.pins["plugins"].items():
            link = self.bin_dir / spec["bin"]
            expect(link.is_symlink(), f"krew bin {link} is not a symlink")
            target = link.resolve(strict=True)
            expect(target.is_file(), f"krew bin {link} is not a symlink to a file")
            expect(
                store in target.parents and root_resolved in target.parents,
                f"krew bin {link} escapes the store: {target}",
            )
            expect(f"/{name}/{spec['version']}/" in str(target), f"{link} -> {target} is not {name} {spec['version']}")
            out[spec["bin"]] = sha256_file(target)
        return out

    def _verify(self, *, record: bool) -> bool:
        idx = self.pins["krew_index"]
        expect(_index_ok(self.root / "index" / "default", idx["url"], idx["commit"]), "KREW_ROOT index drifted")
        # P1-4: Verify kubectl-krew symlink confinement, SHA-256 digest, receipts, and
        # all cached plugin binary digests BEFORE ever executing `kubectl-krew list`, and
        # invoke the verified `kubectl-krew` binary directly by absolute path so a decoy
        # `kubectl-krew-list` on PATH can never preempt it.
        krew_bin, krew_sha = self._verify_krew_bin()
        for name, spec in self.pins["plugins"].items():
            receipt = (self.root / "receipts" / f"{name}.yaml").read_text(encoding="utf-8")
            expect(
                re.search(rf'^\s*version:\s*"?{re.escape(spec["version"])}"?\s*$', receipt, re.M)
                and spec["artifacts"][self.platform]["sha256"] in receipt,
                f"krew receipt for {name} does not record pinned {spec['version']}",
            )
            expect(
                re.search(r"^\s*name:\s*default\s*$", receipt.split("status:", 1)[-1], re.M),
                f"krew receipt for {name} is not sourced from the default (pinned) index",
            )
        digests = self._bin_digests()
        expect(
            digests[self.pins["plugins"]["krew"]["bin"]] == krew_sha,
            "kubectl-krew digest changed between verification steps",
        )
        marker = self.root / self.MARKER
        if not record:
            expect(json.loads(marker.read_text(encoding="utf-8")) == digests, "installed plugin binaries changed")
        listed = self._run([str(krew_bin), "list"], "kubectl-krew list").stdout.split()
        expect(
            sorted(listed) == sorted(self.pins["plugins"]),
            f"kubectl-krew list {listed!r} != index-sourced {sorted(self.pins['plugins'])!r}",
        )
        if record:
            marker.write_text(json.dumps(digests, indent=1, sort_keys=True), encoding="utf-8")
        self.versions = {n: s["version"] for n, s in self.pins["plugins"].items()}
        return True

    def install(self) -> None:
        import fcntl

        self.cache.mkdir(parents=True, exist_ok=True)
        with open(self.cache / "krew-root.lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if (self.root / self.MARKER).is_file():
                try:
                    self.reused = self._verify(record=False)
                    return
                except (AssertionError, OSError, ValueError) as e:
                    print(f"  cached KREW_ROOT failed verification ({e}); rebuilding", flush=True)
            shutil.rmtree(self.root, ignore_errors=True)
            try:
                self._fresh_install()
                self._verify(record=True)
            except BaseException:
                shutil.rmtree(self.root, ignore_errors=True)
                raise

    def _fresh_install(self) -> None:
        idx = self.pins["krew_index"]
        index_src = ensure_index(self.cache, idx["url"], idx["commit"])
        self.root.mkdir(parents=True)
        index_dst = self.root / "index" / "default"
        shutil.copytree(index_src, index_dst, symlinks=True)
        for name, spec in self.pins["plugins"].items():
            art = spec["artifacts"].get(self.platform)
            expect(art is not None, f"no pinned {name} artifact for {self.platform}")
            manifest = (index_dst / "plugins" / f"{name}.yaml").read_text(encoding="utf-8")
            expect(
                re.search(rf'^\s*version:\s*"?{re.escape(spec["version"])}"?\s*$', manifest, re.M),
                f"pinned index manifest {name}.yaml does not carry version {spec['version']}",
            )
            expect(
                art["url"] in manifest and art["sha256"] in manifest,
                f"pinned index manifest {name}.yaml does not carry {art['url']} / {art['sha256']}",
            )

        # Bootstrap: the pinned (SHA256-verified) krew binary installs krew itself.
        krew_art = self.pins["plugins"]["krew"]["artifacts"][self.platform]
        archive = fetch_verified(krew_art["url"], krew_art["sha256"], self.cache)
        boot_dir = self.home / "krew-bootstrap"
        boot_dir.mkdir(parents=True, exist_ok=True)
        boot = boot_dir / "krew"
        with tarfile.open(archive, "r:gz") as tf:
            member = tf.getmember(krew_art["bootstrap_member"])
            expect(member.isfile(), f"{krew_art['bootstrap_member']} is not a regular file")
            src = tf.extractfile(member)
            expect(src is not None, "unreadable krew bootstrap member")
            with open(boot, "wb") as out:
                shutil.copyfileobj(src, out)
        boot.chmod(0o755)
        expect(
            sha256_file(boot) == self._expected_krew_sha256(),
            "extracted krew bootstrap binary SHA-256 mismatch",
        )
        print("  krew install --no-update-index krew (pinned bootstrap)", flush=True)
        self._run([str(boot), "install", "--no-update-index", "krew"], "krew bootstrap install")
        self._install_plugins()

    def _install_plugins(self) -> None:
        """Install every pinned plugin with the SHA-256-verified `kubectl-krew` binary, run
        directly by its absolute store path. Never `kubectl krew install`: kubectl's
        longest-match plugin dispatch would hand that to a `kubectl-krew-install` decoy
        found earlier on PATH."""
        krew_bin, _ = self._verify_krew_bin()
        print(f"  kubectl-krew install --no-update-index {' '.join(PLUGIN_ORDER)}", flush=True)
        self._run(
            [str(krew_bin), "install", "--no-update-index", *PLUGIN_ORDER],
            "kubectl-krew install plugins",
        )


# ---------------------------------------------------------------------------------
# Live harness
# ---------------------------------------------------------------------------------


class HarnessServer:
    """Live `rk-apiserver` (`client_go_harness`) with RBAC, admission, controllers and
    an mTLS `rk-kubelet-streaming` CRI log backend wired through `node_proxy`."""

    def __init__(self, binary: Path, workdir: Path, guard: SignalGuard) -> None:
        self.binary = binary
        self.workdir = workdir
        self.guard = guard
        self.kubeconfig = workdir / "admin.kubeconfig"
        self.readonly_kubeconfig = workdir / "reader.kubeconfig"
        self.kubelet_log_dir = workdir / "kubelet-pods-logs"
        self.kubelet_log_dir.mkdir(parents=True, exist_ok=True)
        self.proc: subprocess.Popen[bytes] | None = None
        self.url = ""
        self.admin_url = ""

    def _read_ready_line(self) -> str:
        proc = self.proc
        expect(proc is not None and proc.stdout is not None, "harness stdout unavailable")
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + DEFAULT_STARTUP_TIMEOUT_S
        buf = bytearray()
        while b"\n" not in buf:
            remaining = deadline - time.monotonic()
            ready, _, _ = select.select([fd], [], [], max(remaining, 0))
            if remaining <= 0 or not ready:
                raise TimeoutError(f"harness did not emit READY (partial stdout={bytes(buf)!r})")
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace")

    def _stderr_tail(self) -> str:
        proc = self.proc
        if proc is None or proc.stderr is None:
            return ""
        fd = proc.stderr.fileno()
        chunks = []
        while True:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if not ready:
                break
            data = os.read(fd, 65536)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("utf-8", errors="replace")[-4000:]

    def __enter__(self) -> HarnessServer:
        try:
            with self.guard.deferred():
                self.proc = subprocess.Popen(
                    [
                        str(self.binary),
                        "--kubeconfig",
                        str(self.kubeconfig),
                        "--readonly-kubeconfig",
                        str(self.readonly_kubeconfig),
                        "--enable-rbac",
                        "--enable-admission",
                        "--enable-controllers",
                        "--enable-node-proxy",
                        "--kubelet-log-dir",
                        str(self.kubelet_log_dir),
                        "--kubelet-node-name",
                        NODE_NAME,
                        "--kubelet-log-poll-ms",
                        "20",
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    start_new_session=True,
                )
            line = self._read_ready_line()
            if not line.startswith("READY "):
                raise RuntimeError(f"harness failed to start: {line!r} stderr={self._stderr_tail()!r}")
            info = json.loads(line.split("READY ", 1)[1])
            self.url = str(info["url"])
            self.admin_url = str(info["admin_url"])
            return self
        except BaseException:
            self._kill()
            raise

    def _kill(self) -> None:
        proc = self.proc
        if proc is None:
            return
        with self.guard.deferred():
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    pipe.close()
            self.proc = None

    def _graceful_shutdown(self, proc: subprocess.Popen[bytes]) -> str | None:
        import http.client
        from urllib.parse import urlsplit

        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        try:
            conn.request("POST", "/shutdown")
            conn.getresponse().read()
        finally:
            conn.close()
        rc = proc.wait(timeout=15)
        if rc != 0:
            return f"harness exited {rc} after /shutdown stderr={self._stderr_tail()!r}"
        return None

    def admin_request(self, method: str, path: str) -> dict | list:
        import http.client
        from urllib.parse import urlsplit

        u = urlsplit(self.admin_url)
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=15)
        try:
            conn.request(method, path)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            expect(resp.status == 200, f"admin {method} {path} returned {resp.status}: {raw}")
            return json.loads(raw)
        finally:
            conn.close()

    def clear_requests(self) -> None:
        """Empty the server-side log of API requests (`DELETE /requests`)."""
        self.admin_request("DELETE", "/requests")

    def get_requests(self) -> list[dict]:
        """Every API request the server received since the last clear, as the server saw
        it (`method`, `target`, ...), whichever client or plugin sent it."""
        data = self.admin_request("GET", "/requests")
        expect(isinstance(data, list), f"expected request log list, got {type(data).__name__}")
        return data

    def __exit__(self, exc_type, exc, tb) -> None:
        proc = self.proc
        error = None
        try:
            if exc_type is None and proc is not None and self.guard.received is None:
                if proc.poll() is not None:
                    error = f"harness exited prematurely (rc={proc.returncode}) stderr={self._stderr_tail()!r}"
                else:
                    try:
                        error = self._graceful_shutdown(proc)
                    except Exception as e:  # noqa: BLE001 - hard-kill in finally either way
                        error = f"graceful harness shutdown failed: {e}"
        finally:
            self._kill()
        if error is not None:
            raise RuntimeError(error)


class Bg:
    """Background process in its own session, registered for signal-safe cleanup."""

    def __init__(self, cmd: list[str], env: dict[str, str], cwd: Path, name: str) -> None:
        self.cmd = cmd
        self.env = env
        self.cwd = cwd
        self.out_file = cwd / f"bg-{name}.out"
        self.err_file = cwd / f"bg-{name}.err"
        self.proc: subprocess.Popen[str] | None = None

    def __enter__(self) -> Bg:
        with open(self.out_file, "w", encoding="utf-8") as so, open(self.err_file, "w", encoding="utf-8") as se:
            with defer_signals():
                p = subprocess.Popen(
                    self.cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=so,
                    stderr=se,
                    text=True,
                    env=self.env,
                    cwd=self.cwd,
                    start_new_session=True,
                )
                register_child(p, pgid=p.pid)
                self.proc = p
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    def stdout(self) -> str:
        return self.out_file.read_text(encoding="utf-8", errors="replace")

    def stderr(self) -> str:
        return self.err_file.read_text(encoding="utf-8", errors="replace")

    def wait_for(self, predicate, *, desc: str, timeout: float = 20.0, stream: str = "stdout") -> str:
        deadline = time.monotonic() + timeout
        while True:
            text = self.stdout() if stream == "stdout" else self.stderr()
            if predicate(text):
                return text
            if self.proc is not None and self.proc.poll() is not None:
                text = self.stdout() if stream == "stdout" else self.stderr()
                if predicate(text):
                    return text
                raise AssertionError(
                    f"background {self.cmd[1:3]} exited (rc={self.proc.returncode}) before {desc}; "
                    f"stdout={self.stdout()[-1500:]!r} stderr={self.stderr()[-1500:]!r}"
                )
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out after {timeout:.0f}s waiting for {desc}; "
                    f"stdout={self.stdout()[-1500:]!r} stderr={self.stderr()[-1500:]!r}"
                )
            time.sleep(0.05)

    def wait_exit(self, timeout: float) -> int:
        expect(self.proc is not None, "process not started")
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as e:
            raise AssertionError(
                f"{self.cmd[1:3]} still running after {timeout:.0f}s; stdout={self.stdout()[-800:]!r} "
                f"stderr={self.stderr()[-800:]!r}"
            ) from e

    def stop(self, sig: int = signal.SIGINT) -> int | None:
        with defer_signals():
            p = self.proc
            if p is None:
                return None
            try:
                if p.poll() is None:
                    kill_process_group(p, sig)
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        kill_process_group(p, signal.SIGKILL)
                        p.wait(timeout=5)
                kill_process_group(p, signal.SIGKILL)
                return p.returncode
            finally:
                unregister_child(p)
                self.proc = None


# ---------------------------------------------------------------------------------
# Gate
# ---------------------------------------------------------------------------------


def _now_s() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cri_line(msg: str) -> str:
    ns = time.time_ns()
    ts = datetime.datetime.fromtimestamp(ns // 1_000_000_000, datetime.timezone.utc)
    return f"{ts.strftime('%Y-%m-%dT%H:%M:%S')}.{ns % 1_000_000_000:09d}Z stdout F {msg}\n"


class DisposableReferenceControlPlane:
    """Completely disposable local pinned upstream `kube-apiserver` + `etcd` owned by
    this gate (via `skewharness.controlplane`) for `--live-reference` diffing.
    Never mutates any external cluster; all state lives under `workdir` and is torn
    down unconditionally in `__exit__`. Like every skew-harness control plane it only
    starts inside a throwaway sandbox (`SKEW_HARNESS_SANDBOX=1`)."""

    def __init__(self, cache_dir: Path, workdir: Path, guard: SignalGuard) -> None:
        self.cache_dir = Path(cache_dir).resolve()
        self.dir = Path(workdir).resolve() / "live-reference-cp"
        self.guard = guard
        self.kubeconfig: Path | None = None

    @staticmethod
    def _pick_free_port(preferred: int = 6443) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", preferred))
                return preferred
            except OSError:
                pass
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def __enter__(self) -> Path:
        # `skew_controlplane.up` refuses to run unless SKEW_HARNESS_SANDBOX=1 (checked again
        # in `parse_args`); it rolls back every daemon it started if it fails part-way.
        self.kubeconfig = skew_controlplane.up(self.dir, self.cache_dir, controllers=False, port=self._pick_free_port(6443))
        return self.kubeconfig

    def __exit__(self, *exc) -> None:
        with self.guard.deferred():
            try:
                skew_controlplane.rollback_started(self.dir)
            finally:
                if self.dir.exists():
                    skew_controlplane.down(self.dir)


class Gate:
    def __init__(
        self,
        server: HarnessServer,
        kubectl: Path,
        version: str,
        krew: KrewInstall,
        workdir: Path,
        *,
        reference_kubeconfig: Path | None = None,
        reference_owned: bool = False,
    ) -> None:
        self.server = server
        self.kubectl_bin = kubectl
        self.version = version
        self.krew = krew
        self.workdir = workdir / "gate"
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.home = self.workdir / "home"
        # A real user's ~/.kube (kubectx/kubens persist the previous context/ns there).
        (self.home / ".kube").mkdir(parents=True, exist_ok=True)
        self.reference_kubeconfig = reference_kubeconfig
        self.reference_owned = reference_owned
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []
        self._ip = 10

    # -- process helpers ----------------------------------------------------------

    def env(self, kubeconfig: Path | None = None) -> dict[str, str]:
        tmp = self.workdir / "tmp"
        tmp.mkdir(exist_ok=True)
        return {
            "PATH": f"{self.krew.bin_dir}:{self.kubectl_bin.parent}:/usr/bin:/bin",
            "HOME": str(self.home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(tmp),
            "TERM": "dumb",
            "NO_COLOR": "1",
            "KUBECONFIG": str(kubeconfig or self.server.kubeconfig),
            "KREW_ROOT": str(self.krew.root),
            "KREW_NO_UPGRADE_CHECK": "1",
            "KUBECTX_IGNORE_FZF": "1",
        }

    def kubectl(
        self,
        *args: str,
        stdin: str | dict | None = None,
        kubeconfig: Path | None = None,
        env: dict[str, str] | None = None,
        timeout: float = 60,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [str(self.kubectl_bin), *args]
        text = "" if stdin is None else stdin if isinstance(stdin, str) else json.dumps(stdin)
        rc, out, err = run_in_group(cmd, text, timeout, env or self.env(kubeconfig), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>")
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def kubectl_bytes(
        self,
        *args: str,
        kubeconfig: Path | None = None,
        timeout: float = 60,
    ) -> subprocess.CompletedProcess[bytes]:
        """`kubectl` with stdout and stderr captured as raw bytes (no decoding, no newline
        translation) for byte-exact comparisons; see `run_in_group_bytes`."""
        cmd = [str(self.kubectl_bin), *args]
        rc, out, err = run_in_group_bytes(cmd, b"", timeout, self.env(kubeconfig), self.workdir)
        if rc is None:
            return subprocess.CompletedProcess(cmd, 124, out, err + f"\n<timed out after {timeout}s>".encode())
        return subprocess.CompletedProcess(cmd, rc, out, err)

    def ok(self, *args: str, **kw) -> str:
        res = self.kubectl(*args, **kw)
        expect_ok(res, "kubectl " + " ".join(args))
        return res.stdout

    def get_json(self, *args: str, **kw) -> dict:
        return json.loads(self.ok("get", *args, "-o", "json", **kw))

    def bg(self, name: str, *args: str, kubeconfig: Path | None = None) -> Bg:
        return Bg([str(self.kubectl_bin), *args], self.env(kubeconfig), self.workdir, name)

    def check(self, name: str, fn) -> None:
        try:
            detail = fn()
            self.passed += 1
            print(f"  [PASS] {name} — {detail}", flush=True)
        except Exception as exc:  # noqa: BLE001
            self.failed += 1
            self.failures.append(f"{name}: {exc}")
            print(f"  [FAIL] {name}: {exc}", flush=True)

    # -- kubelet simulation (this gate is the node's kubelet) ----------------------

    def ensure_ns(self, ns: str) -> None:
        self.ok("create", "namespace", ns)

    def wait_pods(self, ns: str, selector: str, count: int, *, exclude: set[str] = frozenset(), timeout: float = 30) -> list[dict]:
        deadline = time.monotonic() + timeout
        while True:
            pods = [
                p
                for p in self.get_json("pods", "-n", ns, "-l", selector)["items"]
                if not p["metadata"].get("deletionTimestamp") and p["metadata"]["name"] not in exclude
            ]
            if len(pods) == count:
                return sorted(pods, key=lambda p: p["metadata"]["name"])
            expect(time.monotonic() < deadline, f"expected {count} pods for {selector} in {ns}, got {len(pods)}")
            time.sleep(0.2)

    def mark_running(self, ns: str, name: str, *, container_id: str, restarts: int = 0, last_id: str = "") -> dict:
        """Publish kubelet-style Running status (Ready, containerID, restartCount and
        lastState.terminated on restart) for every container of the pod."""
        for _ in range(10):
            pod = self.get_json("pod", name, "-n", ns)
            now = _now_s()
            if "podIP" not in pod.get("status", {}):
                self._ip += 1
            ip = pod.get("status", {}).get("podIP") or f"10.244.1.{self._ip}"
            statuses = []
            for c in pod["spec"]["containers"]:
                cs = {
                    "name": c["name"],
                    "image": c["image"],
                    "imageID": f"{c['image']}@sha256:{'ab' * 32}",
                    "containerID": f"containerd://{container_id}-{c['name']}",
                    "ready": True,
                    "started": True,
                    "restartCount": restarts,
                    "state": {"running": {"startedAt": now}},
                }
                if last_id:
                    cs["lastState"] = {
                        "terminated": {
                            "exitCode": 1,
                            "reason": "Error",
                            "startedAt": now,
                            "finishedAt": now,
                            "containerID": f"containerd://{last_id}-{c['name']}",
                        }
                    }
                statuses.append(cs)
            pod["status"] = {
                "phase": "Running",
                "hostIP": "127.0.0.1",
                "podIP": ip,
                "podIPs": [{"ip": ip}],
                "startTime": pod.get("status", {}).get("startTime") or now,
                "conditions": [
                    {"type": t, "status": "True", "lastTransitionTime": now}
                    for t in ("PodReadyToStartContainers", "Initialized", "Ready", "ContainersReady", "PodScheduled")
                ],
                "containerStatuses": statuses,
            }
            res = self.kubectl("replace", "--subresource=status", "-n", ns, "-f", "-", "-o", "json", stdin=pod)
            if res.returncode == 0:
                return json.loads(res.stdout)
            expect("modified" in res.stderr or "Conflict" in res.stderr, f"mark {ns}/{name} running: {res.stderr}")
        raise AssertionError(f"mark {ns}/{name} running: persistent conflicts")

    def mark_terminated(
        self,
        ns: str,
        name: str,
        *,
        container_id: str,
        phase: str = "Succeeded",
        exit_code: int = 0,
        reason: str = "Completed",
    ) -> dict:
        """Publish kubelet-style Terminated status (state.terminated + Succeeded/Failed phase)
        while leaving the container's `0.log` file intact on disk."""
        for _ in range(10):
            pod = self.get_json("pod", name, "-n", ns)
            now = _now_s()
            ip = pod.get("status", {}).get("podIP") or f"10.244.1.{self._ip}"
            statuses = []
            for c in pod["spec"]["containers"]:
                statuses.append(
                    {
                        "name": c["name"],
                        "image": c["image"],
                        "imageID": f"{c['image']}@sha256:{'ab' * 32}",
                        "containerID": f"containerd://{container_id}-{c['name']}",
                        "ready": False,
                        "started": False,
                        "restartCount": 0,
                        "state": {
                            "terminated": {
                                "exitCode": exit_code,
                                "reason": reason,
                                "startedAt": pod.get("status", {}).get("startTime") or now,
                                "finishedAt": now,
                                "containerID": f"containerd://{container_id}-{c['name']}",
                            }
                        },
                    }
                )
            pod["status"] = {
                "phase": phase,
                "hostIP": "127.0.0.1",
                "podIP": ip,
                "podIPs": [{"ip": ip}],
                "startTime": pod.get("status", {}).get("startTime") or now,
                "conditions": [
                    {"type": "PodReadyToStartContainers", "status": "False", "lastTransitionTime": now},
                    {"type": "Initialized", "status": "True", "lastTransitionTime": now},
                    {"type": "Ready", "status": "False", "reason": "PodCompleted", "lastTransitionTime": now},
                    {"type": "ContainersReady", "status": "False", "reason": "PodCompleted", "lastTransitionTime": now},
                    {"type": "PodScheduled", "status": "True", "lastTransitionTime": now},
                ],
                "containerStatuses": statuses,
            }
            res = self.kubectl("replace", "--subresource=status", "-n", ns, "-f", "-", "-o", "json", stdin=pod)
            if res.returncode == 0:
                return json.loads(res.stdout)
            expect("modified" in res.stderr or "Conflict" in res.stderr, f"mark {ns}/{name} terminated: {res.stderr}")
        raise AssertionError(f"mark {ns}/{name} terminated: persistent conflicts")

    def log_file(self, pod: dict, container: str, attempt: int) -> Path:
        meta = pod["metadata"]
        d = self.server.kubelet_log_dir / f"{meta['namespace']}_{meta['name']}_{meta['uid']}" / container
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{attempt}.log"

    def write_logs(self, path: Path, lines: list[str]) -> None:
        with open(path, "a", encoding="utf-8") as f:
            f.write("".join(cri_line(m) for m in lines))
            f.flush()

    def deployment(self, ns: str, name: str, replicas: int) -> dict:
        return {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": name, "namespace": ns, "labels": {"app": name}},
            "spec": {
                "replicas": replicas,
                "selector": {"matchLabels": {"app": name}},
                "template": {
                    "metadata": {"labels": {"app": name}},
                    "spec": {"nodeName": NODE_NAME, "containers": [{"name": "app", "image": PAUSE_IMAGE}]},
                },
            },
        }

    # -- 1. plugin list -------------------------------------------------------------

    def test_plugin_list(self) -> str:
        env = self.env()
        env["PATH"] = f"{self.krew.bin_dir}:{self.kubectl_bin.parent}"
        res = self.kubectl("plugin", "list", env=env)
        expect_ok(res, "kubectl plugin list")
        bins = sorted(spec["bin"] for spec in self.krew.pins["plugins"].values())
        want = "The following compatible plugins are available:\n\n" + "".join(
            f"{self.krew.bin_dir / b}\n" for b in bins
        )
        expect(res.stdout == want, f"plugin list stdout mismatch:\n{res.stdout!r}\nwant:\n{want!r}")
        expect(res.stderr == "", f"plugin list warnings: {res.stderr!r}")
        return f"{len(bins)} krew plugins discovered, 0 warnings"

    # -- 2. ctx -----------------------------------------------------------------------

    def _ctx_kubeconfig(self) -> Path:
        kc = self.workdir / "ctx" / "config"
        if not kc.exists():
            kc.parent.mkdir(parents=True, exist_ok=True)
            env = self.env()
            env["KUBECONFIG"] = f"{self.server.kubeconfig}:{self.server.readonly_kubeconfig}"
            res = self.kubectl("config", "view", "--flatten", env=env)
            expect_ok(res, "flatten kubeconfigs")
            kc.write_text(res.stdout, encoding="utf-8")
            kc.chmod(0o600)
        return kc

    def whoami(self, kc: Path) -> str:
        return self.ok("auth", "whoami", "-o", "jsonpath={.status.userInfo.username}", kubeconfig=kc).strip()

    def test_ctx(self) -> str:
        kc = self._ctx_kubeconfig()
        admin, reader = "rustkube-admin@rustkube", "rustkube-reader@rustkube"
        res = self.kubectl("ctx", kubeconfig=kc)
        expect_ok(res, "kubectl ctx")
        expect(res.stdout.splitlines() == sorted([admin, reader]), f"ctx list: {res.stdout!r}")
        expect(self.ok("ctx", "-c", kubeconfig=kc).strip() == admin, "ctx -c != admin")

        res = self.kubectl("ctx", reader, kubeconfig=kc)
        expect_ok(res, "kubectl ctx <reader>")
        expect(f'Switched to context "{reader}"' in res.stdout + res.stderr, f"ctx switch msg: {res!r}")
        expect(self.ok("config", "current-context", kubeconfig=kc).strip() == reader, "current-context")
        expect(self.whoami(kc) == "rustkube-reader", "whoami after switch to reader")
        denied = self.kubectl("get", "secrets", "-n", "default", kubeconfig=kc)
        expect_fail(denied, "reader lists secrets")
        expect("forbidden" in denied.stderr.lower(), f"reader 403: {denied.stderr!r}")

        res = self.kubectl("ctx", "-", kubeconfig=kc)
        expect_ok(res, "kubectl ctx -")
        expect(self.ok("ctx", "-c", kubeconfig=kc).strip() == admin, "ctx - did not return to admin")
        expect(self.whoami(kc) == "rustkube-admin", "whoami after ctx -")

        res = self.kubectl("ctx", f"admin={admin}", kubeconfig=kc)
        expect_ok(res, "kubectl ctx rename")
        expect(self.ok("ctx", kubeconfig=kc).splitlines() == sorted(["admin", reader]), "ctx list after rename")
        expect(self.ok("ctx", "-c", kubeconfig=kc).strip() == "admin", "renamed current context")
        expect(self.whoami(kc) == "rustkube-admin", "whoami after rename")

        bad = self.kubectl("ctx", "no-such-context", kubeconfig=kc)
        expect_fail(bad, "kubectl ctx <unknown>")
        expect("no-such-context" in bad.stderr, f"unknown ctx error: {bad.stderr!r}")
        expect(self.ok("ctx", "-c", kubeconfig=kc).strip() == "admin", "failed switch changed context")
        return "list, switch (whoami=rustkube-reader + 403), '-', -c, rename, unknown-context error"

    # -- 3. ns ------------------------------------------------------------------------

    def test_ns(self) -> str:
        kc = self._ctx_kubeconfig()
        self.ensure_ns("krew-ns-a")
        self.ensure_ns("krew-ns-b")
        live = [n["metadata"]["name"] for n in self.get_json("namespaces")["items"]]
        res = self.kubectl("ns", kubeconfig=kc)
        expect_ok(res, "kubectl ns")
        expect(res.stdout.splitlines() == live, f"ns list {res.stdout.splitlines()!r} != live {live!r}")

        res = self.kubectl("ns", "krew-ns-a", kubeconfig=kc)
        expect_ok(res, "kubectl ns krew-ns-a")
        expect('Active namespace is "krew-ns-a"' in res.stdout + res.stderr, f"ns switch msg: {res!r}")
        expect(self.ok("ns", "-c", kubeconfig=kc).strip() == "krew-ns-a", "ns -c")
        minify = self.ok("config", "view", "--minify", "-o", "jsonpath={..namespace}", kubeconfig=kc).strip()
        expect(minify == "krew-ns-a", f"kubeconfig namespace {minify!r}")
        self.ok("create", "configmap", "ns-probe", "--from-literal=k=v", kubeconfig=kc)
        self.ok("get", "configmap", "ns-probe", "-n", "krew-ns-a")

        self.ok("ns", "krew-ns-b", kubeconfig=kc)
        expect(self.ok("ns", "-c", kubeconfig=kc).strip() == "krew-ns-b", "ns switch b")
        self.ok("ns", "-", kubeconfig=kc)
        expect(self.ok("ns", "-c", kubeconfig=kc).strip() == "krew-ns-a", "ns - did not return to a")

        bad = self.kubectl("ns", "no-such-ns", kubeconfig=kc)
        expect_fail(bad, "kubectl ns <unknown>")
        expect('no namespace exists with name "no-such-ns"' in bad.stderr, f"unknown ns error: {bad.stderr!r}")
        expect(self.ok("ns", "-c", kubeconfig=kc).strip() == "krew-ns-a", "failed switch changed namespace")
        return f"list == live ({len(live)} namespaces), switch + namespaced create, '-', -c, unknown-ns error"

    # -- 4. tree ----------------------------------------------------------------------

    def test_tree(self) -> str:
        ns = "krew-tree"
        self.ensure_ns(ns)
        # `apply` (not create) so neat can be checked for last-applied stripping.
        self.ok("apply", "-f", "-", stdin=self.deployment(ns, "web", 2))
        pods = self.wait_pods(ns, "app=web", 2)
        for i, p in enumerate(pods):
            self.mark_running(ns, p["metadata"]["name"], container_id=f"web{i}")
        deploy = self.get_json("deployment", "web", "-n", ns)
        rss = self.get_json("replicasets", "-n", ns, "-l", "app=web")["items"]
        expect(len(rss) == 1, f"expected one ReplicaSet, got {len(rss)}")
        rs = rss[0]
        expect(
            [o["uid"] for o in rs["metadata"].get("ownerReferences", [])] == [deploy["metadata"]["uid"]],
            "ReplicaSet not owned by Deployment",
        )
        for p in pods:
            expect(
                [o["uid"] for o in p["metadata"].get("ownerReferences", [])] == [rs["metadata"]["uid"]],
                "Pod not owned by ReplicaSet",
            )

        def owner(obj: dict) -> dict:
            return {
                "apiVersion": obj["apiVersion"],
                "kind": obj["kind"],
                "name": obj["metadata"]["name"],
                "uid": obj["metadata"]["uid"],
            }

        self.ok(
            "create",
            "-f",
            "-",
            stdin={
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "web-config", "namespace": ns, "ownerReferences": [owner(deploy)]},
                "data": {"k": "v"},
            },
        )
        pod0 = self.get_json("pod", pods[0]["metadata"]["name"], "-n", ns)
        self.ok(
            "create",
            "-f",
            "-",
            stdin={
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "pod-token", "namespace": ns, "ownerReferences": [owner(pod0)]},
                "stringData": {"t": "x"},
            },
        )
        p0, p1 = (p["metadata"]["name"] for p in pods)
        rs_name = rs["metadata"]["name"]
        tree = (
            "Deployment/web",
            [
                ("ConfigMap/web-config", []),
                ("ReplicaSet/" + rs_name, [("Pod/" + p0, [("Secret/pod-token", [])]), ("Pod/" + p1, [])]),
            ],
        )
        # Leading blanks of the NAME cell are column padding once parsed; the drawing
        # characters themselves (`├─`, `└─`, `│ `) are compared exactly.
        want_names = [n.strip() for n in tree_expected_names(tree)]
        res = self.kubectl("tree", "deployment", "web", "-n", ns)
        expect_ok(res, "kubectl tree deployment web")
        expect(res.stderr == "", f"tree stderr: {res.stderr!r}")
        expect(
            res.stdout.splitlines()[0].split() == ["NAMESPACE", "NAME", "READY", "REASON", "STATUS", "AGE"],
            f"tree header: {res.stdout!r}",
        )
        rows = parse_columns(res.stdout)
        expect([r["NAME"] for r in rows] == want_names, f"tree NAME column {[r['NAME'] for r in rows]!r} != {want_names!r}")
        expect(all(r["NAMESPACE"] == ns for r in rows), f"tree namespaces: {rows!r}")
        for r in rows:
            kind = r["NAME"].lstrip("│├└─ ").split("/", 1)[0]
            if kind == "Pod":
                want = ("True", "", "Current")
            else:
                want = ("-", "", "-")
            got = (r["READY"], r["REASON"], r["STATUS"])
            expect(got == want, f"tree {r['NAME']}: READY/REASON/STATUS {got!r} != {want!r}")

        sub = self.kubectl("tree", "rs", rs_name, "-n", ns)
        expect_ok(sub, "kubectl tree rs")
        want_sub = [n.strip() for n in tree_expected_names(tree[1][1])]
        expect([r["NAME"] for r in parse_columns(sub.stdout)] == want_sub, f"tree rs: {sub.stdout!r}")
        bad = self.kubectl("tree", "deployment", "nope", "-n", ns)
        expect_fail(bad, "kubectl tree deployment nope")
        expect("not found" in bad.stderr, f"tree missing object error: {bad.stderr!r}")
        return f"Deployment->ReplicaSet->2 Pods (+ConfigMap, +Secret) exact, rs subtree, NotFound error"

    # -- 5. neat ----------------------------------------------------------------------

    def test_neat(self) -> str:
        ns = "krew-tree"
        stripped_meta = ("managedFields", "uid", "resourceVersion", "creationTimestamp", "generation", "selfLink")

        def check_clean(neat_obj: dict, live: dict, what: str) -> None:
            meta = neat_obj.get("metadata", {})
            for k in stripped_meta:
                expect(k not in meta, f"neat {what}: metadata.{k} not stripped")
            expect("status" not in neat_obj, f"neat {what}: status not stripped")
            expect(
                "kubectl.kubernetes.io/last-applied-configuration" not in (meta.get("annotations") or {}),
                f"neat {what}: last-applied annotation not stripped",
            )
            expect(is_subset(neat_obj, live), f"neat {what}: output contains data not in the live object: {neat_obj!r}")
            expect(
                meta.get("name") == live["metadata"]["name"] and meta.get("namespace") == ns,
                f"neat {what}: identity lost: {meta!r}",
            )

        live_yaml = self.ok("get", "deployment", "web", "-n", ns, "-o", "yaml", "--show-managed-fields")
        live = self.get_json("deployment", "web", "-n", ns, "--show-managed-fields")
        expect("managedFields" in live["metadata"] and "status" in live, "live Deployment lacks managedFields/status")
        expect(
            "kubectl.kubernetes.io/last-applied-configuration" in live["metadata"].get("annotations", {}),
            "live Deployment lacks last-applied annotation",
        )
        res = self.kubectl("neat", "-o", "json", stdin=live_yaml)
        expect_ok(res, "kubectl get -o yaml | kubectl neat")
        dep = json.loads(res.stdout)
        check_clean(dep, live, "stdin Deployment")
        expect(dep["spec"]["replicas"] == 2, "neat lost spec.replicas")
        expect(
            dep["spec"]["template"]["spec"]["containers"][0]["image"] == PAUSE_IMAGE,
            "neat lost the container image",
        )

        pod_name = self.wait_pods(ns, "app=web", 2)[0]["metadata"]["name"]
        res = self.kubectl("neat", "get", "--", "pod", pod_name, "-n", ns, "-o", "json")
        expect_ok(res, "kubectl neat get -- pod")
        pod = json.loads(res.stdout)
        check_clean(pod, self.get_json("pod", pod_name, "-n", ns, "--show-managed-fields"), "get Pod")
        expect(pod["spec"]["containers"][0]["name"] == "app", "neat lost the pod container")

        res = self.kubectl("neat", "get", "--", "deployment", "web", "-n", ns, "-o", "yaml")
        expect_ok(res, "kubectl neat get -- deployment -o yaml")
        dry = self.kubectl("apply", "--dry-run=server", "-f", "-", stdin=res.stdout)
        expect_ok(dry, "server dry-run apply of neat output")
        expect("deployment.apps/web" in dry.stdout and "server dry run" in dry.stdout, f"dry-run: {dry.stdout!r}")
        return "stdin + `neat get --` strip managedFields/status/uid/RV/last-applied; subset of live; dry-run applies"

    # -- 6. view-secret ---------------------------------------------------------------

    def test_view_secret(self) -> str:
        ns = "krew-secrets"
        self.ensure_ns(ns)
        values = {"user": "admin", "pass": "s3cr3t", "multi": "line1\nline2"}
        self.ok(
            "create",
            "-f",
            "-",
            stdin={
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "creds", "namespace": ns},
                "data": {k: base64.b64encode(v.encode()).decode() for k, v in values.items()},
            },
        )
        self.ok("create", "secret", "generic", "solo", "-n", ns, "--from-literal=only=v1")
        self.ok(
            "apply",
            "-f",
            "-",
            stdin={
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "tok", "namespace": ns},
                "stringData": {"token": "abc def"},
            },
        )
        live = {
            k: base64.b64decode(v).decode()
            for k, v in self.get_json("secret", "creds", "-n", ns)["data"].items()
        }
        expect(live == values, f"live secret data {live!r}")

        for key, val in values.items():
            res = self.kubectl("view-secret", "creds", key, "-n", ns)
            expect_ok(res, f"view-secret creds {key}")
            expect(res.stdout == val + "\n", f"view-secret creds {key}: {res.stdout!r}")
        res = self.kubectl("view-secret", "creds", "--all", "-n", ns)
        expect_ok(res, "view-secret --all")
        want_all = "".join(f"{k}='{values[k]}'\n" for k in sorted(values))
        expect(res.stdout == want_all, f"view-secret --all: {res.stdout!r} != {want_all!r}")

        res = self.kubectl("view-secret", "solo", "-n", ns)
        expect_ok(res, "view-secret solo")
        expect(res.stdout == "v1\n", f"view-secret solo stdout {res.stdout!r}")
        expect("Viewing only available key: only" in res.stderr, f"view-secret solo stderr {res.stderr!r}")
        res = self.kubectl("view-secret", "tok", "token", "-n", ns)
        expect_ok(res, "view-secret tok token")
        expect(res.stdout == "abc def\n", f"view-secret stringData: {res.stdout!r}")

        bad = self.kubectl("view-secret", "nope", "-n", ns)
        expect_fail(bad, "view-secret missing secret")
        expect('secrets "nope" not found' in bad.stderr, f"missing secret error {bad.stderr!r}")
        bad = self.kubectl("view-secret", "creds", "zz", "-n", ns)
        expect_fail(bad, "view-secret missing key")
        expect("provided key not found in secret" in bad.stderr, f"missing key error {bad.stderr!r}")
        return "per-key, --all, sole-key, stringData, multi-line, missing secret/key errors == live data"

    # -- 7. who-can -------------------------------------------------------------------

    @staticmethod
    def _rbac_fixture_objects(ns: str, other: str) -> list[dict]:
        def role(kind: str, name: str, rules: list[dict], namespace: str = "") -> dict:
            meta = {"name": name, **({"namespace": namespace} if namespace else {})}
            return {"apiVersion": f"{RBAC_GROUP}/v1", "kind": kind, "metadata": meta, "rules": rules}

        def binding(kind: str, name: str, ref_kind: str, ref: str, subjects: list[dict], namespace: str = "") -> dict:
            meta = {"name": name, **({"namespace": namespace} if namespace else {})}
            return {
                "apiVersion": f"{RBAC_GROUP}/v1",
                "kind": kind,
                "metadata": meta,
                "roleRef": {"apiGroup": RBAC_GROUP, "kind": ref_kind, "name": ref},
                "subjects": subjects,
            }

        def user(n: str) -> dict:
            return {"kind": "User", "apiGroup": RBAC_GROUP, "name": n}

        def group(n: str) -> dict:
            return {"kind": "Group", "apiGroup": RBAC_GROUP, "name": n}

        pods_read = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]}]
        return [
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}},
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": other}},
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "bot", "namespace": ns}},
            role("Role", "pod-reader", pods_read, ns),
            binding("RoleBinding", "alice-reads", "Role", "pod-reader", [user("alice"), group("devs")], ns),
            # Decoys: wrong apiGroup, wrong verb, other namespace, resourceName-scoped.
            role("Role", "pods-in-apps", [{"apiGroups": ["apps"], "resources": ["pods"], "verbs": ["get"]}], ns),
            binding("RoleBinding", "eve-wrong-group", "Role", "pods-in-apps", [user("eve")], ns),
            role("Role", "pod-lister", [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}], ns),
            binding("RoleBinding", "frank-list-only", "Role", "pod-lister", [user("frank")], ns),
            role("Role", "pod-reader", pods_read, other),
            binding("RoleBinding", "grace-reads", "Role", "pod-reader", [user("grace")], other),
            role(
                "Role",
                "cm-app-config",
                [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "update"], "resourceNames": ["app-config"]}],
                ns,
            ),
            binding("RoleBinding", "carol-app-config", "Role", "cm-app-config", [user("carol")], ns),
            role("ClusterRole", "krew-secret-admin", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["*"]}]),
            binding(
                "ClusterRoleBinding",
                "krew-bot-secrets",
                "ClusterRole",
                "krew-secret-admin",
                [{"kind": "ServiceAccount", "name": "bot", "namespace": ns}],
            ),
            role(
                "ClusterRole",
                "krew-deploy-scaler",
                [{"apiGroups": ["apps"], "resources": ["deployments/scale"], "verbs": ["update", "patch"]}],
            ),
            binding("RoleBinding", "dana-scale", "ClusterRole", "krew-deploy-scaler", [user("dana")], ns),
            role("ClusterRole", "krew-probe-reader", [{"nonResourceURLs": ["/krew-probe"], "verbs": ["get"]}]),
            binding("ClusterRoleBinding", "krew-probe-readers", "ClusterRole", "krew-probe-reader", [group("krew-probers")]),
            # Auditor: may read namespaces + all RBAC (rbac group), and list roles in the
            # core group "" in `ns` only, so who-can's SelfSubjectAccessReview (which
            # omits the API group) allows "roles" but denies "rolebindings".
            role(
                "ClusterRole",
                "krew-auditor",
                [
                    {"apiGroups": [""], "resources": ["namespaces"], "verbs": ["get"]},
                    {
                        "apiGroups": [RBAC_GROUP],
                        "resources": ["roles", "rolebindings", "clusterroles", "clusterrolebindings"],
                        "verbs": ["list"],
                    },
                ],
            ),
            binding("ClusterRoleBinding", "krew-auditor", "ClusterRole", "krew-auditor", [user("auditor")]),
            role("Role", "core-roles-lister", [{"apiGroups": [""], "resources": ["roles"], "verbs": ["list"]}], ns),
            binding("RoleBinding", "auditor-core-roles", "Role", "core-roles-lister", [user("auditor")], ns),
        ]

    def _seed_rbac(
        self,
        ns: str,
        other: str,
        *,
        controller_rbac: list[dict] | None = None,
        kubeconfig: Path | None = None,
    ) -> None:
        """Seed test RBAC objects onto an OWNED disposable server (either RustKube's
        ephemeral harness or `--live-reference`'s disposable local `kube-apiserver`).
        NEVER called for an external `--reference-kubeconfig`."""
        expect(
            kubeconfig is None or self.reference_owned,
            "refusing to mutate an external --reference-kubeconfig",
        )
        items: list[dict] = []
        if controller_rbac:
            items.extend(controller_rbac)
        items.extend(self._rbac_fixture_objects(ns, other))
        self.ok(
            "create",
            "-f",
            "-",
            stdin={"apiVersion": "v1", "kind": "List", "items": items},
            kubeconfig=kubeconfig,
        )

    @staticmethod
    def _rbac_grants(kind: str, obj: dict) -> dict[str, object]:
        """What an RBAC object grants, in a form where only a real difference in who may do
        what compares unequal: `rules` of a Role/ClusterRole, `roleRef` and `subjects` of a
        binding. Order inside a rule's lists, order of rules and of subjects, absent versus
        empty fields and the server-defaulted subject `apiGroup` do not matter. Empty for
        kinds that grant nothing by themselves (Namespace, ServiceAccount)."""

        def rule(r: dict) -> tuple:
            fields = ("apiGroups", "resources", "verbs", "resourceNames", "nonResourceURLs")
            return tuple((f, tuple(sorted(r.get(f) or []))) for f in fields)

        def subject(s: dict) -> tuple:
            s_kind = s.get("kind") or ""
            default_group = "" if s_kind == "ServiceAccount" else RBAC_GROUP
            return (s_kind, s.get("apiGroup") or default_group, s.get("namespace") or "", s.get("name") or "")

        if kind in ("Role", "ClusterRole"):
            return {"rules": sorted(rule(r) for r in obj.get("rules") or [])}
        if kind in ("RoleBinding", "ClusterRoleBinding"):
            ref = obj.get("roleRef") or {}
            return {
                "roleRef": (ref.get("apiGroup") or "", ref.get("kind") or "", ref.get("name") or ""),
                "subjects": sorted(subject(s) for s in obj.get("subjects") or []),
            }
        return {}

    def _verify_reference_rbac_readonly(self, ns: str, other: str, *, kubeconfig: Path) -> None:
        """Strictly read-only check that an external `--reference-kubeconfig` already holds
        the pre-seeded RBAC fixture objects WITH THE FIXTURE'S CONTENT: one `kubectl get -o
        json` (HTTP GET) per object, then `rules` (Role/ClusterRole) or `roleRef` and
        `subjects` (bindings) must equal the fixture's (see `_rbac_grants`). A same-name
        object granting something else is a different cluster state, not a verified
        fixture. NEVER runs apply/create/patch/replace/delete."""
        for obj in self._rbac_fixture_objects(ns, other):
            kind = obj["kind"]
            meta = obj["metadata"]
            name = meta["name"]
            obj_ns = meta.get("namespace")
            where = f"{kind} {(obj_ns + '/') if obj_ns else ''}{name}"
            cmd = ["get", RBAC_FIXTURE_RESOURCES[kind], name]
            if obj_ns:
                cmd.extend(["-n", obj_ns])
            cmd.extend(["-o", "json"])
            res = self.kubectl(*cmd, kubeconfig=kubeconfig)
            expect(
                res.returncode == 0,
                f"external --reference-kubeconfig is read-only and missing pre-seeded {where} "
                f"(pre-seed the fixture objects or pass "
                f"--live-reference for a disposable local kube-apiserver): {res.stderr.strip()!r}",
            )
            want = self._rbac_grants(kind, obj)
            if not want:
                continue
            try:
                live = json.loads(res.stdout)
            except ValueError:
                live = None
            expect(isinstance(live, dict), f"external --reference-kubeconfig returned no JSON object for {where}: {res.stdout[:200]!r}")
            got = self._rbac_grants(kind, live)
            changed = sorted(f for f in want if got.get(f) != want[f])
            expect(
                not changed,
                f"external --reference-kubeconfig {where} exists but differs from the gate's fixture in {changed}: "
                f"reference={ {f: got.get(f) for f in changed}!r} fixture={ {f: want[f] for f in changed}!r} "
                "(the reference must hold exactly the fixture RBAC; re-seed it, or pass --live-reference "
                "for a disposable local kube-apiserver)",
            )

    def _verify_reference_controller_rbac(self, golden_objs: list[dict], *, kubeconfig: Path) -> None:
        """Read-only proof that the golden's `upstream_controller_rbac` (seeded into RustKube)
        is exactly the set of `system:controller:*` ClusterRoles / ClusterRoleBindings the
        live reference bootstrapped: same names, rules, roleRefs and subjects."""
        for kind, resource, fields in (
            ("ClusterRole", "clusterroles", ("rules",)),
            ("ClusterRoleBinding", "clusterrolebindings", ("roleRef", "subjects")),
        ):
            live = self.get_json(resource, kubeconfig=kubeconfig)["items"]
            got = {
                o["metadata"]["name"]: {f: o.get(f) for f in fields}
                for o in live
                if o["metadata"]["name"].startswith("system:controller:")
            }
            want = {o["metadata"]["name"]: {f: o.get(f) for f in fields} for o in golden_objs if o["kind"] == kind}
            expect(
                got == want,
                f"golden upstream_controller_rbac {kind}s differ from the live reference: "
                f"only-reference={sorted(set(got) - set(want))} only-golden={sorted(set(want) - set(got))} "
                f"changed={sorted(n for n in set(got) & set(want) if got[n] != want[n])}",
            )

    def sar(self, subject: dict, ns: str, attrs: dict) -> bool:
        """Live SubjectAccessReview for a binding subject."""
        if subject["kind"] == "ServiceAccount":
            user = f"system:serviceaccount:{subject['namespace']}:{subject['name']}"
            groups = ["system:serviceaccounts", f"system:serviceaccounts:{subject['namespace']}", "system:authenticated"]
        elif subject["kind"] == "Group":
            user, groups = "krew-gate-probe", [subject["name"]]
        else:
            user, groups = subject["name"], []
        spec: dict = {"user": user, "groups": groups}
        if attrs.get("non_resource_url"):
            spec["nonResourceAttributes"] = {"verb": attrs["verb"], "path": attrs["non_resource_url"]}
        else:
            ra = {"verb": attrs["verb"], "group": attrs.get("group", ""), "resource": attrs["resource"]}
            for k_attr, k_api in (("subresource", "subresource"), ("name", "name")):
                if attrs.get(k_attr):
                    ra[k_api] = attrs[k_attr]
            if ns:
                ra["namespace"] = ns
            spec["resourceAttributes"] = ra
        out = self.ok(
            "create",
            "-f",
            "-",
            "-o",
            "json",
            stdin={"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview", "spec": spec},
        )
        return bool(json.loads(out).get("status", {}).get("allowed"))

    def _plugin_reference(self) -> Path | None:
        """The reference the who-can plugin itself may be run against: only the disposable
        `--live-reference` this gate owns. who-can's permission check POSTs a
        SelfSubjectAccessReview (needs the `create` verb), so it is never run against an
        external `--reference-kubeconfig`, which only receives GET/LIST fixture checks
        (`_check_external_reference`)."""
        return self.reference_kubeconfig if self.reference_owned else None

    def _check_external_reference(self, ns: str, other: str, golden: dict, *, kubeconfig: Path) -> None:
        """EVERYTHING this gate sends to an external `--reference-kubeconfig`: `kubectl get`
        (HTTP GET/LIST) of the bootstrapped `system:controller:*` RBAC and of each
        pre-seeded fixture object, whose rules / roleRef / subjects must equal the fixture's.
        No plugin, no create/apply/patch/replace/delete."""
        self._verify_reference_controller_rbac(golden["upstream_controller_rbac"], kubeconfig=kubeconfig)
        self._verify_reference_rbac_readonly(ns, other, kubeconfig=kubeconfig)

    def _who_can_case(
        self,
        case_id: str,
        golden_case: dict,
        *,
        ns: str,
        attrs: dict,
        decoys: list[dict],
        sar_cache: dict[tuple, bool],
    ) -> int:
        """Compare RustKube's live `kubectl who-can` output RAW byte-for-byte (ZERO
        filtering: the exact stdout and stderr bytes, AND the complete `-o json`) against
        the authoritative upstream `kube-apiserver v1.37.3` golden fixture, plus optional
        live diffing against the disposable `--live-reference` and live
        SubjectAccessReview checks for every listed subject and decoy."""
        args = list(golden_case["args"])
        plugin_ref = self._plugin_reference()
        res = self.kubectl_bytes("who-can", *args)
        expect_ok(res, f"kubectl who-can {' '.join(args)}")
        expect(res.stderr == golden_bytes(golden_case["raw_stderr"]), f"who-can {case_id} stderr: {res.stderr!r}")
        expect(
            res.stdout == golden_bytes(golden_case["raw_stdout"]),
            f"who-can {case_id} ({' '.join(args)}) raw stdout mismatch vs upstream golden:\n"
            f"{res.stdout!r}\n--- upstream golden ---\n{golden_bytes(golden_case['raw_stdout'])!r}",
        )

        if plugin_ref is not None:
            ref = self.kubectl_bytes("who-can", *args, kubeconfig=plugin_ref)
            expect_ok(ref, f"reference kubectl who-can {' '.join(args)}")
            expect(
                res.stderr == ref.stderr,
                f"who-can {case_id} stderr mismatch vs live reference: {res.stderr!r} != {ref.stderr!r}",
            )
            expect(
                res.stdout == ref.stdout,
                f"who-can {case_id} raw stdout mismatch vs live reference:\n"
                f"{res.stdout!r}\n--- reference ---\n{ref.stdout!r}",
            )

        res_json = self.kubectl_bytes("who-can", *args, "-o", "json")
        expect_ok(res_json, f"who-can {' '.join(args)} -o json")
        expect(
            res_json.stderr == golden_bytes(golden_case.get("raw_json_stderr", "")),
            f"who-can {case_id} -o json stderr: {res_json.stderr!r}",
        )
        if "raw_json_stdout" in golden_case:
            expect(
                res_json.stdout == golden_bytes(golden_case["raw_json_stdout"]),
                f"who-can {case_id} -o json raw stdout mismatch vs upstream golden:\n"
                f"{res_json.stdout!r}\n--- upstream golden ---\n{golden_bytes(golden_case['raw_json_stdout'])!r}",
            )
        json_start = res_json.stdout.index(b"{")
        got_json = json.loads(res_json.stdout[json_start:])
        want_json = golden_case["raw_json"]
        expect(
            got_json == want_json,
            f"who-can {case_id} -o json mismatch vs upstream golden:\n{got_json!r}\n!=\n{want_json!r}",
        )
        if plugin_ref is not None:
            ref_j = self.kubectl_bytes("who-can", *args, "-o", "json", kubeconfig=plugin_ref)
            expect_ok(ref_j, f"reference who-can {' '.join(args)} -o json")
            expect(
                res_json.stderr == ref_j.stderr,
                f"who-can {case_id} -o json stderr mismatch vs live reference: {res_json.stderr!r} != {ref_j.stderr!r}",
            )
            expect(
                res_json.stdout == ref_j.stdout,
                f"who-can {case_id} -o json raw stdout mismatch vs live reference",
            )
            ref_json = json.loads(ref_j.stdout[ref_j.stdout.index(b"{") :])
            expect(
                got_json == ref_json,
                f"who-can {case_id} -o json mismatch vs live reference",
            )

        listed = who_can_listed_subjects(golden_case["raw_stdout"])
        checked = 0
        attrs_key = tuple(sorted(attrs.items()))
        for _is_rb, subj in listed:
            key = (subj["kind"], subj["name"], subj.get("namespace", ""), ns, attrs_key)
            allowed = sar_cache.get(key)
            if allowed is None:
                allowed = self.sar(subj, ns, attrs)
                sar_cache[key] = allowed
            expect(allowed, f"SAR denies upstream-listed subject {subj!r} ({case_id})")
            checked += 1
        listed_names = {s["name"] for _, s in listed}
        for d in decoys:
            expect(not self.sar(d, ns, attrs), f"SAR allows decoy {d!r} ({case_id})")
            expect(d["name"] not in listed_names, f"decoy {d['name']} listed by who-can for {case_id}")
        return checked

    def _who_can_error_case(self, eid: str, err_golden: dict, up_ver: str) -> None:
        """A failing `who-can` invocation: exit code and the exact stdout/stderr bytes equal
        the upstream golden (and the disposable `--live-reference`, when one is used)."""
        bad = self.kubectl_bytes("who-can", *err_golden["args"])
        expect_fail(bad, f"who-can {eid}")
        want_out, want_err = golden_bytes(err_golden["raw_stdout"]), golden_bytes(err_golden["raw_stderr"])
        expect(
            bad.returncode == err_golden["returncode"] and bad.stdout == want_out and bad.stderr == want_err,
            f"who-can {eid} error mismatch vs upstream {up_ver}: "
            f"rc={bad.returncode} stdout={bad.stdout!r} stderr={bad.stderr!r} != want "
            f"rc={err_golden['returncode']} stdout={want_out!r} stderr={want_err!r}",
        )
        plugin_ref = self._plugin_reference()
        if plugin_ref is not None:
            ref_bad = self.kubectl_bytes("who-can", *err_golden["args"], kubeconfig=plugin_ref)
            expect(
                bad.returncode == ref_bad.returncode and bad.stdout == ref_bad.stdout and bad.stderr == ref_bad.stderr,
                f"who-can {eid} error mismatch vs live reference: {bad.stderr!r} != {ref_bad.stderr!r}",
            )

    def test_external_reference_readonly(self) -> str:
        """HTTP-level proof that an external `--reference-kubeconfig` run is read-only.

        RustKube's own live server stands in for the external reference: the complete
        who-can comparison is run again exactly as it runs with `--reference-kubeconfig`
        (a separate kubeconfig, `reference_owned=False`), and the server's request log is
        read after every command addressed to that kubeconfig. The assertion is therefore
        on the HTTP methods the server really received, including any request a plugin
        issues on its own, not on the names of the commands the gate ran.

        A control then runs the real who-can plugin through the same recorder and requires
        its `POST selfsubjectaccessreviews` to show up: the recorder does see
        plugin-internal writes, and that POST is the reason who-can is only ever compared
        against the disposable `--live-reference`."""
        golden = json.loads(GOLDEN_WHO_CAN_FILE.read_text(encoding="utf-8"))
        ns, other = "krew-rbac", "krew-rbac-other"
        ext_kc = self.workdir / "external-reference.kubeconfig"
        shutil.copyfile(self.server.kubeconfig, ext_kc)

        seen: list[tuple[str, str, str]] = []  # (method, target, kubectl subcommand)

        def recording(inner):
            def run(*args: str, **kw):
                if kw.get("kubeconfig") != ext_kc:
                    return inner(*args, **kw)
                self.server.clear_requests()
                res = inner(*args, **kw)
                seen.extend((str(r["method"]), str(r["target"]), args[0]) for r in self.server.get_requests())
                return res

            return run

        saved = (self.reference_kubeconfig, self.reference_owned)
        self.kubectl = recording(self.kubectl)  # type: ignore[method-assign]
        self.kubectl_bytes = recording(self.kubectl_bytes)  # type: ignore[method-assign]
        self.reference_kubeconfig, self.reference_owned = ext_kc, False
        try:
            detail = self._who_can_compare(golden, ns, other)
            self.assert_read_only_requests(seen)
            fixtures = self._rbac_fixture_objects(ns, other)
            for obj in fixtures:
                expect(
                    any(t.split("?")[0].endswith("/" + obj["metadata"]["name"]) for _, t, _ in seen),
                    f"no GET recorded for fixture {obj['kind']} {obj['metadata']['name']}",
                )
            expect("read-only --reference-kubeconfig fixtures" in detail, f"external reference mode not taken: {detail!r}")

            # Control: the same recorder sees a write issued inside a plugin.
            checked = len(seen)
            expect_ok(self.kubectl_bytes("who-can", "get", "pods", "-n", ns, kubeconfig=ext_kc), "control who-can")
            control = seen[checked:]
            expect(
                any(m == "POST" and "/selfsubjectaccessreviews" in t for m, t, _ in control),
                f"request log did not record who-can's SelfSubjectAccessReview POST: {sorted({(m, t) for m, t, _ in control})[:20]!r}",
            )

            # Control (R5 P1-6): the fixture check compares content. With real kubectl and
            # the live server: give the `alice-reads` RoleBinding another subject and the
            # `pod-reader` Role another verb under their unchanged names (written through
            # the gate's OWN kubeconfig, restored below); the read-only check addressed to
            # the "external" kubeconfig must now refuse both, still sending only GETs.
            verified = len(seen)
            for resource, obj_name, field, edit in (
                ("rolebinding", "alice-reads", "subjects", lambda o: o["subjects"][0].update(name="mallory")),
                ("role", "pod-reader", "rules", lambda o: o["rules"][0]["verbs"].append("delete")),
            ):
                original = self.get_json(resource, obj_name, "-n", ns)
                tampered = json.loads(json.dumps(original))
                edit(tampered)
                self.ok("replace", "-f", "-", stdin=tampered)
                try:
                    refusal = ""
                    try:
                        self._verify_reference_rbac_readonly(ns, other, kubeconfig=ext_kc)
                    except AssertionError as exc:
                        refusal = str(exc)
                finally:
                    restore = self.get_json(resource, obj_name, "-n", ns)
                    restore.update({k: original[k] for k in ("rules", "roleRef", "subjects") if k in original})
                    self.ok("replace", "-f", "-", stdin=restore)
                expect(
                    f"{ns}/{obj_name} exists but differs from the gate's fixture in ['{field}']" in refusal,
                    f"same-name {resource} {obj_name} with different {field} was accepted as a verified fixture: {refusal[:300]!r}",
                )
            self._verify_reference_rbac_readonly(ns, other, kubeconfig=ext_kc)  # restored: verified again
            self.assert_read_only_requests(seen[verified:])
        finally:
            del self.kubectl, self.kubectl_bytes  # back to the class methods
            self.reference_kubeconfig, self.reference_owned = saved
        return (
            f"external-reference run sent {checked} requests ({len(fixtures)} fixtures + system:controller:* RBAC), "
            "all HTTP GET per the server-side request log; controls: who-can itself POSTs a SelfSubjectAccessReview, "
            "and a same-name RoleBinding / Role with another subject / rule is refused"
        )

    @staticmethod
    def assert_read_only_requests(seen: list[tuple[str, str, str]]) -> None:
        """Every recorded `(method, target, subcommand)` is a `kubectl get` sent as HTTP GET."""
        expect(seen, "no request reached the external reference at all")
        writes = sorted({(m, t.split("?")[0], sub) for m, t, sub in seen if m != "GET"})
        expect(not writes, f"non-GET requests sent to an external --reference-kubeconfig: {writes[:10]!r}")
        subs = sorted({sub for _, _, sub in seen})
        expect(subs == ["get"], f"commands other than `kubectl get` reached an external --reference-kubeconfig: {subs!r}")

    def test_who_can(self) -> str:
        golden = json.loads(GOLDEN_WHO_CAN_FILE.read_text(encoding="utf-8"))
        ns, other = "krew-rbac", "krew-rbac-other"
        self._seed_rbac(ns, other, controller_rbac=golden["upstream_controller_rbac"])
        return self._who_can_compare(golden, ns, other)

    def _who_can_compare(self, golden: dict, ns: str, other: str) -> str:
        """The who-can comparison proper (RustKube's fixtures already seeded): reference
        preparation, the 8 queries, the SelfSubjectAccessReview path and the 2 errors."""
        up_ver = golden["upstream"]["server_version"]["gitVersion"]
        if self.reference_kubeconfig is not None:
            if self.reference_owned:
                # Disposable local kube-apiserver v1.37.3 already bootstraps system:controller:*;
                # seed only the test fixtures (torn down on exit).
                self._verify_reference_controller_rbac(golden["upstream_controller_rbac"], kubeconfig=self.reference_kubeconfig)
                self._seed_rbac(ns, other, kubeconfig=self.reference_kubeconfig)
            else:
                # External --reference-kubeconfig is STRICTLY read-only: GET/LIST fixture
                # checks only. Neither a write nor the who-can plugin ever reaches it.
                self._check_external_reference(ns, other, golden, kubeconfig=self.reference_kubeconfig)

        user = lambda n: {"kind": "User", "name": n}  # noqa: E731
        cases = golden["cases"]
        sar_cache: dict[tuple, bool] = {}
        total = 0
        total += self._who_can_case(
            "get-pods",
            cases["get-pods"],
            ns=ns,
            attrs={"verb": "get", "group": "", "resource": "pods"},
            decoys=[user("eve"), user("frank"), user("grace"), user("carol")],
            sar_cache=sar_cache,
        )
        total += self._who_can_case(
            "get-cm-named",
            cases["get-cm-named"],
            ns=ns,
            attrs={"verb": "get", "group": "", "resource": "configmaps", "name": "app-config"},
            decoys=[user("alice")],
            sar_cache=sar_cache,
        )
        total += self._who_can_case(
            "get-cm-other",
            cases["get-cm-other"],
            ns=ns,
            attrs={"verb": "get", "group": "", "resource": "configmaps", "name": "other-config"},
            decoys=[user("carol")],
            sar_cache=sar_cache,
        )
        total += self._who_can_case(
            "update-deploy-scale",
            cases["update-deploy-scale"],
            ns=ns,
            attrs={"verb": "update", "group": "apps", "resource": "deployments", "subresource": "scale"},
            decoys=[user("alice")],
            sar_cache=sar_cache,
        )
        total += self._who_can_case(
            "delete-secrets",
            cases["delete-secrets"],
            ns=ns,
            attrs={"verb": "delete", "group": "", "resource": "secrets"},
            decoys=[user("alice"), user("carol")],
            sar_cache=sar_cache,
        )
        total += self._who_can_case(
            "get-nonresource",
            cases["get-nonresource"],
            ns="",
            attrs={"verb": "get", "non_resource_url": "/krew-probe"},
            decoys=[user("alice")],
            sar_cache=sar_cache,
        )
        total += self._who_can_case(
            "list-pods-all-ns",
            cases["list-pods-all-ns"],
            ns="",
            attrs={"verb": "list", "group": "", "resource": "pods"},
            decoys=[user("dana")],
            sar_cache=sar_cache,
        )
        # SelfSubjectAccessReview path: who-can's SSAR omits the API group, so the
        # auditor (core-group "roles" grant only) gets exactly one warning — verified
        # directly against upstream kube-apiserver v1.37.3 golden output!
        for res_name, allowed in (("roles", True), ("rolebindings", False)):
            out = self.ok(
                "create",
                "-f",
                "-",
                "-o",
                "json",
                "--as=auditor",
                # kubectl's client-side schema fallback would list CRDs, which the
                # auditor may not do (identical upstream); the review itself is the point.
                "--validate=false",
                stdin={
                    "apiVersion": "authorization.k8s.io/v1",
                    "kind": "SelfSubjectAccessReview",
                    "spec": {"resourceAttributes": {"verb": "list", "resource": res_name, "namespace": ns}},
                },
            )
            got = bool(json.loads(out).get("status", {}).get("allowed"))
            expect(got is allowed, f"SSAR list {res_name} as auditor: allowed={got}, want {allowed}")
        total += self._who_can_case(
            "get-pods-as-auditor",
            cases["get-pods-as-auditor"],
            ns=ns,
            attrs={"verb": "get", "group": "", "resource": "pods"},
            decoys=[],
            sar_cache=sar_cache,
        )

        for eid, err_golden in golden["errors"].items():
            self._who_can_error_case(eid, err_golden, up_ver)

        if self.reference_kubeconfig is None:
            ref_note = ""
        elif self.reference_owned:
            ref_note = " + disposable --live-reference"
        else:
            ref_note = (
                " + read-only --reference-kubeconfig fixtures (GET/LIST only; rules, roleRef and subjects compared; "
                "who-can is never run against it)"
            )
        return (
            f"8 queries + 2 errors RAW byte-exact (+complete json, 0 filtered rows) vs upstream kube-apiserver {up_ver} golden{ref_note}, "
            f"SSAR warning path, {total} listed subjects SAR-allowed, decoys denied"
        )

    # -- 8. stern + kubectl logs -f across restarts -------------------------------------

    def test_stern(self) -> str:
        ns = "krew-stern"
        self.ensure_ns(ns)
        self.ok("create", "-f", "-", stdin=self.deployment(ns, "chatty", 2))
        pods = self.wait_pods(ns, "app=chatty", 2)
        a, b = pods
        an, bn = a["metadata"]["name"], b["metadata"]["name"]
        expected: list[str] = []

        def emit(pod: dict, attempt: int, msgs: list[str]) -> None:
            self.write_logs(self.log_file(pod, "app", attempt), msgs)
            expected.extend(f"{pod['metadata']['name']} app {m}" for m in msgs)

        emit(a, 0, [f"a-run0-{i}" for i in range(3)])
        emit(b, 0, [f"b-run0-{i}" for i in range(3)])
        self.mark_running(ns, an, container_id="a0")
        self.mark_running(ns, bn, container_id="b0")

        def lines(text: str) -> list[str]:
            return [ln for ln in text.splitlines() if ln]

        def has_all(want: list[str]):
            return lambda t: all(w in lines(t) for w in want)

        with self.bg("stern", "stern", "deployment/chatty", "-n", ns, "--color", "never") as stern, self.bg(
            "logs-f", "logs", "-f", an, "-n", ns
        ) as logs_f:
            stern.wait_for(has_all(expected), desc="initial lines of both pods")
            logs_f.wait_for(lambda t: "a-run0-2" in t, desc="kubectl logs -f initial")
            emit(a, 0, ["a-run0-live"])
            emit(b, 0, ["b-run0-live"])
            stern.wait_for(has_all(expected), desc="live lines")

            # Container restart of A: last words, then attempt 1 with a new containerID.
            emit(a, 0, ["a-run0-last-words"])
            emit(a, 1, ["a-run1-0"])
            self.mark_running(ns, an, container_id="a1", restarts=1, last_id="a0")
            stern.wait_for(has_all(expected), desc="post-restart line of A")
            stern.wait_for(
                lambda t: t.count(f"- {an} › app") == 1 and t.count(f"+ {an} › app") == 2,
                desc="stern + / - / + lifecycle for the restarted container",
                stream="stderr",
            )
            rc = logs_f.wait_exit(15)
            expect(rc == 0, f"kubectl logs -f exited rc={rc} stderr={logs_f.stderr()!r}")
            want_f = [f"a-run0-{i}" for i in range(3)] + ["a-run0-live", "a-run0-last-words"]
            expect(lines(logs_f.stdout()) == want_f, f"kubectl logs -f output {logs_f.stdout()!r}")
            emit(a, 1, ["a-run1-live"])

            # Pod restart of B: deleted (kubelet confirms + tears down its logs), the
            # ReplicaSet replaces it, and the new pod starts logging.
            self.ok("delete", "pod", bn, "-n", ns, "--grace-period=0", "--force")
            shutil.rmtree(self.server.kubelet_log_dir / f"{ns}_{bn}_{b['metadata']['uid']}")
            stern.wait_for(lambda t: f"- {bn} › app" in t, desc="old pod tail ended", stream="stderr")
            c = self.wait_pods(ns, "app=chatty", 1, exclude={an, bn})[0]
            cn = c["metadata"]["name"]
            expect(cn != bn, "replacement pod reused the deleted pod's name")
            emit(c, 0, [f"c-run0-{i}" for i in range(2)])
            self.mark_running(ns, cn, container_id="c0")
            stern.wait_for(has_all(expected), desc="replacement pod lines")
            emit(c, 0, ["c-run0-live"])
            emit(a, 1, ["a-run1-final"])
            stern.wait_for(has_all(expected), desc="final live lines")
            time.sleep(0.5)
            out, err = stern.stdout(), stern.stderr()

        # Ordered per (pod, container) stream: lost, duplicated AND reordered lines fail.
        got = lines(out)
        order_errs = stern_order_mismatches(got, expected)
        expect(not order_errs, "stern lines:\n" + "\n".join(order_errs) + f"\ngot\n{got}\nwant\n{expected}")
        lifecycle = [ln for ln in err.splitlines() if ln[:2] in ("+ ", "- ")]
        want_counts = {
            f"+ {an} › app": 2,
            f"- {an} › app": 1,
            f"+ {bn} › app": 1,
            f"- {bn} › app": 1,
            f"+ {cn} › app": 1,
        }
        got_counts = {k: lifecycle.count(k) for k in want_counts}
        expect(got_counts == want_counts and len(lifecycle) == 6, f"stern lifecycle {lifecycle!r}")
        unexpected = [ln for ln in err.splitlines() if ln and ln not in want_counts]
        expect(not unexpected, f"stern stderr noise: {unexpected!r}")

        res = self.kubectl("stern", "deployment/chatty", "-n", ns, "--color", "never", "--no-follow")
        expect_ok(res, "stern --no-follow")
        want_nf = [
            ln for ln in expected if ln.startswith(f"{an} app a-run1") or ln.startswith(f"{cn} app ")
        ]
        nf_errs = stern_order_mismatches(lines(res.stdout), want_nf)
        expect(not nf_errs, "stern --no-follow:\n" + "\n".join(nf_errs) + f"\ngot {res.stdout!r}")

        # P1-1: Completed/Terminated Pod whose 0.log remains readable on disk:
        # `kubectl logs -f` MUST drain all lines and exit cleanly with rc=0 (never hang).
        job_pod = json.loads(
            self.ok(
                "create",
                "-f",
                "-",
                "-o",
                "json",
                stdin={
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "oneshot-job", "namespace": ns},
                    "spec": {
                        "nodeName": NODE_NAME,
                        "restartPolicy": "Never",
                        "containers": [{"name": "app", "image": PAUSE_IMAGE}],
                    },
                },
            )
        )
        job_log = self.log_file(job_pod, "app", 0)
        self.write_logs(job_log, ["job-line-0", "job-line-1"])
        self.mark_running(ns, "oneshot-job", container_id="job0")
        with self.bg("logs-f-completed", "logs", "-f", "oneshot-job", "-n", ns) as job_follow:
            job_follow.wait_for(lambda t: "job-line-1" in t, desc="completed-pod logs -f initial")
            self.write_logs(job_log, ["job-line-final"])
            self.mark_terminated(ns, "oneshot-job", container_id="job0")
            expect(job_log.is_file(), "0.log must remain intact on disk during completed-pod follow test")
            rc = job_follow.wait_exit(15)
            expect(rc == 0, f"completed-pod kubectl logs -f exited rc={rc} stderr={job_follow.stderr()!r}")
            expect(
                lines(job_follow.stdout()) == ["job-line-0", "job-line-1", "job-line-final"],
                f"completed-pod kubectl logs -f output {job_follow.stdout()!r}",
            )
        after_done = self.kubectl("logs", "-f", "oneshot-job", "-n", ns, timeout=15)
        expect_ok(after_done, "kubectl logs -f on already-completed Pod")
        expect(
            lines(after_done.stdout) == ["job-line-0", "job-line-1", "job-line-final"],
            f"already-completed kubectl logs -f output {after_done.stdout!r}",
        )

        return (
            f"{len(expected)} lines across container restart (+/-/+) and pod replacement, 0 lost/dup; "
            "logs -f ends cleanly on restart AND completed Pod (0.log intact); --no-follow"
        )

    def run_all(self) -> bool:
        for name, fn in (
            ("plugin-list", self.test_plugin_list),
            ("ctx", self.test_ctx),
            ("ns", self.test_ns),
            ("tree", self.test_tree),
            ("neat", self.test_neat),
            ("view-secret", self.test_view_secret),
            ("who-can", self.test_who_can),
            ("external-reference-read-only", self.test_external_reference_readonly),
            ("stern", self.test_stern),
        ):
            self.check(name, fn)
        return self.failed == 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="RustKube Phase-2 test-kubectl-krew-plugins gate")
    ap.add_argument("--harness-bin", help="Path to built rk-apiserver client_go_harness binary")
    ap.add_argument("--cache-dir", default=str(default_cache_dir()), help="krew index/archive cache")
    ap.add_argument(
        "--kubectl-cache-dir", default=str(skew_install.default_cache_dir()), help="Pinned kubectl cache directory"
    )
    ap.add_argument(
        "--reference-kubeconfig",
        help="Optional external upstream kubeconfig whose bootstrapped system:controller:* RBAC and "
        "pre-seeded fixture objects (rules, roleRef and subjects, not just names) are verified with "
        "GET/LIST only (strictly read-only: nothing is "
        "written and the who-can plugin, which POSTs a SelfSubjectAccessReview, is never run against "
        "it; use --live-reference to diff plugin output against upstream)",
    )
    ap.add_argument(
        "--live-reference",
        action="store_true",
        help="Spin up and tear down a completely disposable local pinned kube-apiserver v1.37.3 + etcd "
        "via skewharness.controlplane and diff all kubectl who-can outputs against it "
        "(throwaway sandbox only: requires SKEW_HARNESS_SANDBOX=1)",
    )
    ap.add_argument("--self-test", action="store_true", help="Run pure helper checks only")
    args = ap.parse_args(argv)
    if args.live_reference and args.reference_kubeconfig:
        ap.error("--live-reference and --reference-kubeconfig are mutually exclusive")
    if args.live_reference and os.environ.get("SKEW_HARNESS_SANDBOX") != "1":
        ap.error(
            "--live-reference starts a disposable etcd + kube-apiserver on loopback and only runs "
            "inside a throwaway sandbox (set SKEW_HARNESS_SANDBOX=1 there)"
        )
    # P2-3: Resolve path arguments immediately at intake so later cwd changes never break them.
    args.cache_dir = Path(args.cache_dir).resolve()
    args.kubectl_cache_dir = Path(args.kubectl_cache_dir).resolve()
    args.harness_bin = Path(args.harness_bin).resolve() if args.harness_bin else None
    args.reference_kubeconfig = Path(args.reference_kubeconfig).resolve() if args.reference_kubeconfig else None
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return self_test()
    if not args.harness_bin:
        raise SystemExit("error: --harness-bin is required")
    self_test()

    pins = json.loads(PINS_FILE.read_text(encoding="utf-8"))
    versions = skew_install.load_versions()
    slot = pins["kubectl_slot"]
    kubectl_version = versions["kubectl"][slot]["version"]
    kubectl = skew_install.resolve(args.kubectl_cache_dir, "kubectl", slot)
    t0 = time.monotonic()
    with SignalGuard() as guard:
        try:
            with tempfile.TemporaryDirectory(prefix="rk-kubectl-krew-") as td:
                workdir = Path(td)
                krew = KrewInstall(pins, args.cache_dir, kubectl, workdir)
                krew.install()
                plugins = ", ".join(f"{k}={v}" for k, v in krew.versions.items())
                print(
                    f"==> [test-kubectl-krew-plugins] {'verified cached' if krew.reused else 'freshly krew-installed'} "
                    f"KREW_ROOT {krew.root} (krew-index {pins['krew_index']['commit'][:12]}): {plugins}",
                    flush=True,
                )
                with HarnessServer(args.harness_bin, workdir, guard) as server:
                    print(
                        f"==> [test-kubectl-krew-plugins] live rk-apiserver at {server.url} "
                        f"(kubectl {slot}={kubectl_version})",
                        flush=True,
                    )
                    if args.live_reference:
                        with DisposableReferenceControlPlane(args.kubectl_cache_dir, workdir, guard) as ref_kc:
                            print(
                                f"==> [test-kubectl-krew-plugins] disposable upstream kube-apiserver reference ready ({ref_kc})",
                                flush=True,
                            )
                            gate = Gate(
                                server,
                                kubectl,
                                kubectl_version,
                                krew,
                                workdir,
                                reference_kubeconfig=ref_kc,
                                reference_owned=True,
                            )
                            gate.run_all()
                    else:
                        gate = Gate(
                            server,
                            kubectl,
                            kubectl_version,
                            krew,
                            workdir,
                            reference_kubeconfig=args.reference_kubeconfig,
                            reference_owned=False,
                        )
                        gate.run_all()
        except Interrupted as exc:
            with guard.deferred():
                kill_children()
            print(f"test-kubectl-krew-plugins: interrupted by {signal.Signals(exc.signum).name}", file=sys.stderr)
            return exc.exit_code
    elapsed = round(time.monotonic() - t0, 2)
    print(
        f"==> [test-kubectl-krew-plugins] summary: {gate.passed} passed, {gate.failed} failed ({elapsed}s) "
        f"[kubectl {slot}={kubectl_version}; {plugins}]",
        flush=True,
    )
    if gate.failures:
        print("FAILURES:", file=sys.stderr)
        for f in gate.failures:
            print("  -", f, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
