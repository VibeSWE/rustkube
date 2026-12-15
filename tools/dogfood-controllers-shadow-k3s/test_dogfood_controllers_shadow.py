#!/usr/bin/env python3
# RustKube Phase-1 build-graph gate `dogfood-controllers-shadow-k3s`.
#
# `rustkube controller-manager --shadow-read-only` runs the RustKube Deployment,
# ReplicaSet and EndpointSlice controllers against a live cluster through a
# fail-closed read-only client (every POST/PUT/PATCH/DELETE refused before
# dispatch) and reports, per controller, where they would have written
# something different from what the cluster's own controller manager wrote.
#
# Modes (exactly one):
#   --self-test                 offline checks, no binaries (the target entry point runs
#                               against a fake `rustkube` script), no network; safe under
#                               `python3`, `python3 -O` and `python3 -B -OO`
#                               (no `assert` statements and no docstrings are relied on)
#   --bin-dir DIR               live check against the SHIPPED binaries in DIR
#                               (`rustkube` + `rustkube-server-single`): starts a private
#                               loopback single-node server (--fake-runtime --audit-log,
#                               data dir inside the private workdir), applies rbac-readonly.yaml with the server's
#                               admin identity, mints a token for the read-only
#                               ServiceAccount, converges a Deployment + Service, then:
#                                 1. shadows with the read-only identity: exit 0, zero-diff
#                                    report with positive evidence (see evidence_errors), RBAC
#                                    preflight read-only, and the server audit log shows ONLY
#                                    get/list/watch (+ SelfSubject{Access,Rules}Review POSTs)
#                                    from that identity;
#                                 2. shadows with the ADMIN identity: refused (exit 4) by the
#                                    preflight before any controller starts;
#                                 3. shadows with the ADMIN identity and --rbac-preflight=off:
#                                    the client gate alone keeps the over-privileged token from
#                                    sending a single non-read request (audit log).
#   --target-kubeconfig FILE    one shadow run against an EXTERNAL cluster (test VM; the
#                               operator applied rbac-readonly.yaml and handed over the
#                               read-only kubeconfig). Never applies anything; the harness
#                               checks report / exit-code agreement, the verdict, and positive
#                               evidence: preflight present and read-only, reads > 0,
#                               observations > 0, zero reconcile errors (warm-up + measure),
#                               every controller reconciled DURING THE MEASURE PHASE, and a measured window >= --min-window (default:
#                               --measure). `--measure` / `--duration` may be days long
#                               (e.g. 168h for the 7-day exit criterion): the run timeout is
#                               settle + measure + sync bounds + a grace period, never capped.
#
# Every artifact (kubeconfigs, tokens, reports, server data, audit log, server log) lives in
# ONE private 0700 directory under $TMPDIR (files 0600; the harness runs with umask 077, which
# its children inherit) that is removed on exit, including on SIGTERM / SIGINT (exit 143 /
# 130), together with every child process group the harness started.
#
# Exit codes: 0 PASS, 1 FAIL, 2 usage, 130/143 interrupted.

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

GATE = "dogfood-controllers-shadow-k3s"
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import dogfood_server

RBAC_YAML = HERE / "rbac-readonly.yaml"

READ_VERBS = ("get", "list", "watch")
WRITE_VERBS = ("create", "update", "patch", "delete", "deletecollection")
SHADOW_NS = "rustkube-shadow"
SHADOW_SA = "rustkube-controller-shadow"
SHADOW_ROLE = "rustkube:controller-shadow:read-only"
SHADOW_USER = f"system:serviceaccount:{SHADOW_NS}:{SHADOW_SA}"
REPORT_SCHEMA = "rustkube.dev/controller-shadow-report/v1"
SHADOW_KINDS = (
    ("", "namespaces"),
    ("", "nodes"),
    ("", "pods"),
    ("", "services"),
    ("apps", "deployments"),
    ("apps", "replicasets"),
    ("discovery.k8s.io", "endpointslices"),
)
# Mirror of rk_controller_manager::shadow::rbac::WRITE_PROBES: every (group, resource) whose
# writes the preflight proves denied, with the mutating subresources probed besides it.
WRITE_PROBES = (
    ("", "pods", ("status", "eviction", "binding", "ephemeralcontainers", "resize", "exec", "attach", "portforward", "proxy")),
    ("", "nodes", ("status", "proxy")),
    ("", "services", ("status", "proxy")),
    ("", "namespaces", ("status", "finalize")),
    ("", "endpoints", ()),
    ("", "serviceaccounts", ("token",)),
    ("", "events", ()),
    ("events.k8s.io", "events", ()),
    ("apps", "deployments", ("status", "scale", "finalizers")),
    ("apps", "replicasets", ("status", "scale", "finalizers")),
    ("apps", "statefulsets", ("status", "scale", "finalizers")),
    ("apps", "daemonsets", ("status", "finalizers")),
    ("batch", "jobs", ("status", "finalizers")),
    ("batch", "cronjobs", ("status",)),
    ("discovery.k8s.io", "endpointslices", ()),
)
WRITE_TARGETS = sum(1 + len(subs) for _, _, subs in WRITE_PROBES)
# Mirror of rbac::EXEC_PROXY_SUBRESOURCES: core-group (resource, subresource) pairs on which even
# get/list/watch executes or proxies through the workload; every verb on them must be denied.
EXEC_PROXY_SUBRESOURCES = (
    ("nodes", "proxy"),
    ("pods", "proxy"),
    ("services", "proxy"),
    ("pods", "exec"),
    ("pods", "attach"),
    ("pods", "portforward"),
)
# SelfSubjectAccessReviews per preflight (rbac::PREFLIGHT_ACCESS_REVIEWS); one
# SelfSubjectRulesReview per namespace comes on top.
PREFLIGHT_ACCESS_REVIEWS = (
    len(SHADOW_KINDS) * len(READ_VERBS) + WRITE_TARGETS * len(WRITE_VERBS) + len(EXEC_PROXY_SUBRESOURCES) * len(READ_VERBS)
)
REVIEW_RESOURCES = ("selfsubjectaccessreviews", "selfsubjectrulesreviews")
# Run-timeout model: both phases sync informers (--sync-timeout each), drain, snapshot.
SYNC_TIMEOUT_S = 60.0
TIMEOUT_GRACE_S = 300.0
VERDICT_EXIT = {"zero-diff": 0, "diverged": 1, "incomplete": 3}
EXIT_USAGE = 2
EXIT_REFUSED = 4
FAILURE_EXIT = {"usage": EXIT_USAGE, "error": 3, "refused": EXIT_REFUSED}
CONTROLLERS = ("deployment", "replicaset", "endpointslice")
E2E_NS = "shadow-e2e"


class GateFailure(Exception):
    pass


class Interrupted(Exception):
    def __init__(self, signum: int) -> None:
        super().__init__(f"signal {signum}")
        self.signum = signum


def expect(cond: object, msg: object = "check failed") -> None:
    if not cond:
        raise GateFailure(str(msg))


def log(msg: str) -> None:
    print(f"[{GATE}] {msg}", file=sys.stderr, flush=True)


def harden_umask() -> int:
    """Every file / dir the harness or its children create is private (0600 / 0700)."""
    return os.umask(0o077)


def open_private(path: Path):
    """A NEW 0600 file (never follows a symlink, never reuses an existing file)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "wb")


def parse_duration(v: str) -> float:
    """Seconds of a `rustkube` duration (500ms, 30s, 2m, 1h or bare seconds)."""
    m = re.fullmatch(r"(\d+)(ms|h|m|s)?", v.strip())
    if m is None:
        raise GateFailure(f"not a duration like 30s / 2m / 168h: {v!r}")
    n = int(m.group(1))
    return {"ms": n / 1000.0, "h": n * 3600.0, "m": n * 60.0, "s": float(n), None: float(n)}[m.group(2)]


def shadow_timeout(settle_s: float, measure_s: float, sync_s: float = SYNC_TIMEOUT_S) -> float:
    """Wall-clock bound of one shadow run: both windows, both informer syncs, a grace period.

    Scales with the requested windows (a 7-day --measure gets > 7 days); never capped."""
    return settle_s + measure_s + 2 * sync_s + TIMEOUT_GRACE_S


# ---------------------------------------------------------------------------
# Cleanup registry: private workdirs + child process groups, run on exit and
# on SIGTERM / SIGINT.
# ---------------------------------------------------------------------------

_CLEANUPS: list = []


def _on_signal(signum: int, _frame: object) -> None:
    raise Interrupted(signum)


def install_signal_handlers() -> None:
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)


def run_cleanups() -> list[str]:
    errors: list[str] = []
    old = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        while _CLEANUPS:
            fn = _CLEANUPS.pop()
            try:
                fn()
            except Exception as e:  # noqa: BLE001 - cleanup must continue
                errors.append(f"cleanup {getattr(fn, '__name__', fn)}: {e}")
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    return errors


def kill_group(proc: subprocess.Popen, grace: float = 5.0) -> None:
    if proc.poll() is not None:
        return
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5.0)):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def spawn(cmd: list[str], **kw) -> subprocess.Popen:
    # Signals are deferred while the child is registered, so a SIGTERM can never
    # leave an unregistered process group behind.
    old = {s: signal.signal(s, signal.SIG_IGN) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        proc = subprocess.Popen(cmd, start_new_session=True, **kw)

        def stop_child(p: subprocess.Popen = proc) -> None:
            kill_group(p)

        _CLEANUPS.append(stop_child)
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    return proc


class PrivateWorkdir:
    def __init__(self, base: str | None = None) -> None:
        base_dir = Path(base or tempfile.gettempdir())
        expect(base_dir.is_dir(), f"temp base {base_dir} is not a directory")
        self.base = base_dir.resolve()
        self.path = Path(tempfile.mkdtemp(prefix=f"rk-{GATE}-", dir=str(self.base)))
        os.chmod(self.path, 0o700)
        st = os.lstat(self.path)
        expect(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), "workdir is not a real dir")
        expect(st.st_uid == os.getuid(), "workdir not owned by us")
        expect(stat.S_IMODE(st.st_mode) == 0o700, f"workdir mode {oct(st.st_mode)}")
        expect(self.path.resolve().parent == self.base, "workdir escaped its temp base")

        def remove_workdir(p: Path = self.path) -> None:
            shutil.rmtree(p, ignore_errors=True)

        _CLEANUPS.append(remove_workdir)

    def confine(self, rel: str) -> Path:
        p = (self.path / rel).resolve()
        expect(p == self.path or self.path in p.parents, f"{rel!r} escapes the private workdir")
        return p

    def write_secret(self, rel: str, data: bytes | str) -> Path:
        p = self.confine(rel)
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        raw = data.encode() if isinstance(data, str) else data
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        return p

    def audit_permissions(self) -> list[str]:
        bad = []
        for root, dirs, files in os.walk(self.path):
            for name in dirs + files:
                p = Path(root) / name
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode):
                    target = (Path(root) / os.readlink(p)).resolve()
                    if not (target == self.path or self.path in target.parents):
                        bad.append(f"{p}: symlink out of the workdir")
                elif stat.S_IMODE(st.st_mode) & 0o077:
                    bad.append(f"{p}: group/other access {oct(stat.S_IMODE(st.st_mode))}")
        return bad


# ---------------------------------------------------------------------------
# RBAC manifest: lint (mirror of rk_controller_manager::shadow::rbac) + parse
# ---------------------------------------------------------------------------


def covers_exec_proxy(group: str, resource: str) -> bool:
    """Mirror of rbac::covers_exec_proxy: `resource` reaches an EXEC_PROXY_SUBRESOURCES pair."""
    if group not in ("", "*"):
        return False
    if resource == "*":
        return True
    parent, sep, sub = resource.partition("/")
    return bool(sep) and any(parent in ("*", r) and sub in ("*", s) for r, s in EXEC_PROXY_SUBRESOURCES)


def _unquote(s: str) -> str:
    return s.strip().strip("\"'")


def _flow_items(v: str) -> list[str]:
    inner = v.strip().lstrip("[").rstrip("]").strip()
    return [_unquote(i) for i in inner.split(",")] if inner else []


# Mirror of rbac::UNSUPPORTED_YAML: outside quotes, these fail the lint closed.
_UNSUPPORTED_YAML = frozenset("&*!{}|>?%@`\\")
_FAIL_CLOSED = "unsupported YAML; the lint fails closed"
_RBAC_LIST_KEYS = ("verbs", "resources", "apiGroups")


class _YamlSubsetError(ValueError):
    """A YAML construct the lint does not model (it fails closed on it)."""


def _strip_comment(raw: str) -> str:
    """Mirror of rbac::strip_comment: cut the comment, refuse unmodelled YAML."""
    quote = None
    after_space = True
    for i, c in enumerate(raw):
        if c == "\\":
            raise _YamlSubsetError("escape sequence `\\`")
        if quote:
            if c == quote:
                quote = None
        elif c == "#" and after_space:
            return raw[:i]
        elif c in "\"'":
            quote = c
        elif c in _UNSUPPORTED_YAML:
            raise _YamlSubsetError(f"indicator {c!r}")
        after_space = c.isspace()
    if quote:
        raise _YamlSubsetError(f"quoted scalar left open by {quote!r}")
    return raw


def _split_key(t: str) -> tuple[str, str] | None:
    """Mirror of rbac::split_key: split at YAML's mapping `:` outside quotes."""
    quote = None
    for i, c in enumerate(t):
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "[],":
            return None
        elif c == ":" and (i + 1 == len(t) or t[i + 1].isspace()):
            return t[:i], t[i + 1 :]
    return None


def _yaml_scalar(raw: str) -> str:
    """Mirror of rbac::scalar: plain, 'single' ('' = ') or "double"; else fail closed."""
    s = raw.strip()
    if s.startswith('"'):
        if len(s) >= 2 and s.endswith('"') and '"' not in s[1:-1]:
            return s[1:-1]
    elif s.startswith("'"):
        if len(s) >= 2 and s.endswith("'") and "'" not in s[1:-1].replace("''", ""):
            return s[1:-1].replace("''", "'")
    else:
        nested = s == "-" or s.startswith("- ") or s.endswith(":") or ": " in s or ":\t" in s
        if not nested and '"' not in s and "'" not in s:
            return s
    raise _YamlSubsetError(f"scalar {s!r}")


def _flow_pieces(line: str) -> list[str]:
    """Mirror of rbac::flow_pieces: split after every `[`, `]`, `,` outside quotes."""
    pieces: list[str] = []
    quote = None
    start = 0
    for i, c in enumerate(line):
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "[],":
            pieces.append(line[start : i + 1])
            start = i + 1
    if start < len(line):
        pieces.append(line[start:])
    return pieces


class _RbacLint:
    """Mirror of rbac::Lint. A list is named by its RBAC key, or "" for any other key."""

    def __init__(self) -> None:
        self.problems: list[str] = []
        self.block: str | None = None  # the key whose `- item` lines follow
        self.flow_list = ""
        self.flow_depth = 0  # > 0: a flow sequence is open
        self.pending = ""  # a plain scalar continued on the next line
        self.pending_line = 0
        self.in_role_ref = False

    def problem(self, n: int, msg: str) -> None:
        self.problems.append(f"line {n}: {msg}")

    def line(self, n: int, raw: str) -> None:
        try:
            line = _strip_comment(raw)
        except _YamlSubsetError as e:
            self.problem(n, f"{e} ({_FAIL_CLOSED})")
            return
        t = line.strip()
        if not t:
            return
        if self.flow_depth:
            self.feed_flow(t, n)
            return
        if not line.startswith(" ") and not t.startswith("-"):
            self.in_role_ref = t.startswith("roleRef:")
        if t == "---":
            self.block = None
            return
        dash = t.startswith("- ")
        body = t[2:].lstrip() if dash else t
        kv = _split_key(body)
        if kv is not None:
            self.block = None
            self.key_value(kv[0], kv[1].strip(), n)
        elif self.block is not None and (dash or body.startswith("[")):
            lst = self.block
            if not dash:
                self.block = None
            self.list_value(lst, body, n)
        else:
            self.problem(n, f"{body!r} is neither `key: value` nor a list item ({_FAIL_CLOSED})")

    def key_value(self, k: str, v: str, n: int) -> None:
        try:
            key = _yaml_scalar(k)
        except _YamlSubsetError as e:
            self.problem(n, f"key {e} ({_FAIL_CLOSED})")
            return
        if not key:
            self.problem(n, f"empty key ({_FAIL_CLOSED})")
            return
        if key == "aggregationRule":
            self.problem(n, "aggregationRule can silently add write verbs")
        elif key == "nonResourceURLs":
            self.problem(n, "nonResourceURLs are not needed by the shadow identity")
        lst = key if key in _RBAC_LIST_KEYS else ""
        if not v:
            self.block = lst
        elif v.startswith("["):
            self.list_value(lst, v, n)
        elif lst:
            self.problem(n, f"{key} must be a sequence, not {v!r} ({_FAIL_CLOSED})")
        else:
            try:
                name = _yaml_scalar(v)
            except _YamlSubsetError as e:
                self.problem(n, f"{e} ({_FAIL_CLOSED})")
                return
            if key == "name" and self.in_role_ref and name != SHADOW_ROLE:
                self.problem(n, f"roleRef binds the shadow subject to {name!r}, not {SHADOW_ROLE!r}")

    def list_value(self, lst: str, v: str, n: int) -> None:
        if v.startswith("["):
            self.flow_list, self.flow_depth, self.pending, self.pending_line = lst, 1, "", n
            self.feed_flow(v[1:], n)
        else:
            self.item(lst, v, n)

    def feed_flow(self, line: str, n: int) -> None:
        for piece in _flow_pieces(line):
            if not self.flow_depth:
                if piece.strip():
                    self.problem(n, f"{piece.strip()!r} after a flow sequence ({_FAIL_CLOSED})")
                continue
            delim = piece[-1] if piece[-1] in "[]," else None
            body = (piece[:-1] if delim else piece).strip()
            if body:
                if self.pending:
                    self.pending += " "
                else:
                    self.pending_line = n
                self.pending += body
            if delim is None:
                continue
            item, self.pending = self.pending, ""
            self.item(self.flow_list, item, self.pending_line)
            if delim == "[":
                self.flow_depth += 1
            elif delim == "]":
                self.flow_depth -= 1

    def item(self, lst: str, raw: str, n: int) -> None:
        if not raw.strip():
            return
        try:
            item = _yaml_scalar(raw)
        except _YamlSubsetError as e:
            self.problem(n, f"{e} ({_FAIL_CLOSED})")
            return
        if not lst:
            return
        if item == "*":
            self.problem(n, f"wildcard {lst} {item!r}")
        elif lst == "resources" and covers_exec_proxy("", item):
            self.problem(n, f"resource {item!r} executes or proxies through the workload even for get")
        elif lst == "verbs" and item not in READ_VERBS:
            self.problem(n, f"verb {item!r} is not read-only (allowed: get, list, watch)")


def lint_rbac_yaml(text: str) -> list[str]:
    """Mirror of rbac::lint_rbac_yaml: block and (wrapped, nested) flow lists of
    plain/quoted scalars; any other YAML construct is itself a violation."""
    lint = _RbacLint()
    last = 0
    for last, raw in enumerate(text.splitlines(), 1):
        lint.line(last, raw)
    if lint.flow_depth:
        lint.problem(last, f"flow sequence `[` never closed ({_FAIL_CLOSED})")
    return lint.problems


def _scalar(v: str) -> object:
    v = v.strip()
    if v.startswith("["):
        return _flow_items(v)
    if v in ("true", "false"):
        return v == "true"
    return _unquote(v)


def parse_manifest(text: str) -> list[dict]:
    """Block-YAML subset: maps, `- ` sequences (also at the parent's indent), flow lists."""
    docs: list[dict] = []
    for chunk in re.split(r"^---\s*$", text, flags=re.M):
        lines = []
        for raw in chunk.splitlines():
            if raw.strip() and not raw.lstrip().startswith("#"):
                lines.append([len(raw) - len(raw.lstrip(" ")), raw.strip()])
        if lines:
            doc, i = _parse_block(lines, 0, 0)
            expect(i == len(lines) and isinstance(doc, dict), "unparsed manifest lines")
            docs.append(doc)
    return docs


def _parse_block(lines: list, i: int, indent: int) -> tuple[object, int]:
    if lines[i][1].startswith("- "):
        seq = []
        while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
            item = lines[i][1][2:]
            if ":" in item:
                lines[i] = [indent + 2, item]
                val, i = _parse_map(lines, i, indent + 2)
            else:
                val, i = _scalar(item), i + 1
            seq.append(val)
        return seq, i
    return _parse_map(lines, i, indent)


def _parse_map(lines: list, i: int, indent: int) -> tuple[dict, int]:
    out: dict = {}
    while i < len(lines) and lines[i][0] == indent and not lines[i][1].startswith("- "):
        k, v = (x.strip() for x in lines[i][1].split(":", 1))
        i += 1
        if v:
            out[k] = _scalar(v)
        elif i < len(lines) and (lines[i][0] > indent or (lines[i][0] == indent and lines[i][1].startswith("- "))):
            out[k], i = _parse_block(lines, i, lines[i][0])
        else:
            out[k] = None
    return out, i


def manifest_problems(docs: list[dict]) -> list[str]:
    problems = []
    kinds = [d.get("kind") for d in docs]
    expect(kinds == ["Namespace", "ServiceAccount", "ClusterRole", "ClusterRoleBinding"], f"kinds {kinds}")
    role = docs[2]
    for r in role.get("rules") or []:
        for v in r.get("verbs") or []:
            if v not in READ_VERBS:
                problems.append(f"ClusterRole grants {v!r} on {r.get('resources')}")
    granted = {(g, res) for r in role.get("rules") or [] for g in r.get("apiGroups") or [] for res in r.get("resources") or []}
    if granted != set(SHADOW_KINDS):
        problems.append(f"ClusterRole resources {sorted(granted)} != {sorted(SHADOW_KINDS)}")
    binding = docs[3]
    if (binding.get("roleRef") or {}).get("name") != SHADOW_ROLE:
        problems.append(f"binding roleRef {binding.get('roleRef')}")
    subjects = binding.get("subjects") or []
    if subjects != [{"kind": "ServiceAccount", "name": SHADOW_SA, "namespace": SHADOW_NS}]:
        problems.append(f"binding subjects {subjects}")
    return problems


# ---------------------------------------------------------------------------
# Report / exit-code agreement, divergences, audit
# ---------------------------------------------------------------------------


def report_errors(obj: dict, exit_code: int, *, want_zero_diff: bool) -> list[str]:
    errs: list[str] = []
    if obj.get("ok") is False:
        kind = (obj.get("error") or {}).get("kind")
        code = (obj.get("error") or {}).get("exit_code")
        if FAILURE_EXIT.get(kind) != exit_code or code != exit_code:
            errs.append(f"failure object kind={kind} exit_code={code} disagrees with process exit {exit_code}")
        if want_zero_diff:
            errs.append(f"shadow run failed: {obj.get('error')}")
        return errs
    if obj.get("schema") != REPORT_SCHEMA or obj.get("mode") != "shadow-read-only":
        return [f"not a shadow report: schema={obj.get('schema')} mode={obj.get('mode')}"]
    verdict = obj.get("verdict")
    if VERDICT_EXIT.get(verdict) != exit_code:
        errs.append(f"verdict {verdict} disagrees with process exit {exit_code}")
    ctrls = obj.get("controllers") or {}
    total = sum(int(c.get("diverged", 0)) for c in ctrls.values())
    if total != obj.get("total_divergences"):
        errs.append(f"total_divergences {obj.get('total_divergences')} != sum of controllers {total}")
    for name, c in ctrls.items():
        if len(c.get("divergences") or []) != c.get("diverged"):
            errs.append(f"{name}: diverged={c.get('diverged')} but {len(c.get('divergences') or [])} divergences listed")
    if (verdict == "zero-diff") != (total == 0 and not obj.get("errors") and verdict != "incomplete"):
        errs.append(f"verdict {verdict} inconsistent with {total} divergences / errors {obj.get('errors')}")
    rec_total = sum(int(c.get("reconcile_errors", 0)) for c in ctrls.values())
    if "reconcile_errors" in obj and rec_total != obj.get("reconcile_errors"):
        errs.append(f"reconcile_errors {obj.get('reconcile_errors')} != sum of controllers {rec_total}")
    if (rec_total or obj.get("reconcile_errors")) and verdict != "incomplete":
        errs.append(f"{max(rec_total, int(obj.get('reconcile_errors') or 0))} failed reconcile(s) but verdict {verdict}")
    gate = obj.get("gate") or {}
    if gate.get("mutations_forwarded") != 0:
        errs.append(f"ZERO-WRITE INVARIANT: {gate.get('mutations_forwarded')} mutating request(s) forwarded")
    if gate.get("mutations_blocked") and verdict != "incomplete":
        errs.append(f"{gate.get('mutations_blocked')} refused mutation(s) but verdict {verdict}")
    pre = obj.get("rbac_preflight")
    if pre is not None and not (pre.get("reads_allowed") and pre.get("writes_denied")) and verdict != "incomplete":
        errs.append("identity is not read-only but the verdict is not incomplete")
    if want_zero_diff:
        if verdict != "zero-diff":
            errs.append(f"expected zero-diff, got {verdict}: {divergence_summary(obj)} errors={obj.get('errors')}")
        missing = [c for c in CONTROLLERS if c not in ctrls]
        if missing:
            errs.append(f"report lacks controllers {missing}")
        if gate.get("mutations_blocked"):
            errs.append(f"{gate.get('mutations_blocked')} mutation(s) had to be refused: {gate.get('blocked')}")
    return errs


def evidence_errors(obj: dict, *, controllers: tuple[str, ...] = CONTROLLERS, min_window_s: float = 0.0) -> list[str]:
    """Positive evidence a passing report must carry (an empty / blind run is never a PASS)."""
    if obj.get("ok") is False or obj.get("schema") != REPORT_SCHEMA:
        return ["no shadow report"]
    errs: list[str] = []
    pre = obj.get("rbac_preflight")
    if not isinstance(pre, dict):
        errs.append("no RBAC preflight in the report (run with --rbac-preflight required)")
    else:
        if pre.get("writes_denied") is not True or pre.get("reads_allowed") is not True:
            errs.append(f"preflight not read-only: reads_allowed={pre.get('reads_allowed')} writes_denied={pre.get('writes_denied')}")
        if int(pre.get("access_review_posts") or 0) < PREFLIGHT_ACCESS_REVIEWS:
            errs.append(f"preflight sent {pre.get('access_review_posts')} reviews < {PREFLIGHT_ACCESS_REVIEWS}")
        if not pre.get("rules_reviews"):
            errs.append("preflight reviewed no namespace's rules")
    if int((obj.get("gate") or {}).get("reads_forwarded") or 0) <= 0:
        errs.append("zero reads: the run observed nothing")
    observed = obj.get("observed") or {}
    if sum(int(observed.get(k) or 0) for k in ("deployments", "replicasets", "pods", "endpointslices")) <= 0:
        errs.append(f"zero observations: {observed}")
    if obj.get("reconcile_errors") != 0:
        errs.append(f"reconcile_errors={obj.get('reconcile_errors')} (must be present and 0)")
    ctrls = obj.get("controllers") or {}
    if sorted(ctrls) != sorted(controllers):
        errs.append(f"controllers {sorted(ctrls)} != requested {sorted(controllers)}")
    # Only measure-phase reconciles are evidence: warm-up activity alone proves nothing about the
    # measured window (errors of BOTH phases are already refused via reconcile_errors).
    idle = [n for n, c in ctrls.items() if int(c.get("measure_reconciles") or 0) <= 0]
    if idle:
        errs.append(f"controllers that never reconciled during the measure phase: {idle}")
    split = [
        n
        for n, c in ctrls.items()
        if int(c.get("reconciles") or 0) != int(c.get("warmup_reconciles") or 0) + int(c.get("measure_reconciles") or 0)
    ]
    if split:
        errs.append(f"reconciles != warmup_reconciles + measure_reconciles for {split}")
    window_ms = min_window_s * 1000.0
    measure_ms = float(obj.get("measure_ms") or 0)
    elapsed_ms = float(obj.get("elapsed_ms") or 0)
    if measure_ms < window_ms:
        errs.append(f"measure window {measure_ms:.0f}ms < required {window_ms:.0f}ms")
    if elapsed_ms < max(window_ms, measure_ms + float(obj.get("settle_ms") or 0)):
        errs.append(f"run lasted {elapsed_ms:.0f}ms, shorter than its windows / the required {window_ms:.0f}ms")
    return errs


def divergence_summary(obj: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, c in (obj.get("controllers") or {}).items():
        items = [f"{d.get('kind')} {d.get('object')}" for d in c.get("divergences") or []]
        if items:
            out[name] = items
    return out


def audit_check(lines: list[str], user: str, *, allow_reviews: bool) -> tuple[int, int, list[str]]:
    """(reads, access reviews, violations) of `user` in JSON-lines audit records."""
    reads = reviews = 0
    bad: list[str] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        rec = json.loads(raw)
        if (rec.get("user") or {}).get("username") != user:
            continue
        verb = rec.get("verb", "")
        if verb in READ_VERBS:
            reads += 1
        elif (
            allow_reviews
            and verb == "create"
            and rec.get("apiGroup") == "authorization.k8s.io"
            and rec.get("resource") in REVIEW_RESOURCES
        ):
            reviews += 1
        else:
            bad.append(f"{verb} {rec.get('path')} -> {rec.get('statusCode')}")
    return reads, reviews, bad


# ---------------------------------------------------------------------------
# Minimal HTTPS client for the server's admin kubeconfig
# ---------------------------------------------------------------------------


def kubeconfig_field(text: str, key: str) -> str:
    m = re.search(rf"^\s*{re.escape(key)}:\s*(\S+)\s*$", text, flags=re.M)
    expect(m is not None, f"kubeconfig has no {key}")
    return _unquote(m.group(1))


class Api:
    def __init__(self, work: PrivateWorkdir, kubeconfig: Path) -> None:
        text = kubeconfig.read_text(encoding="utf-8")
        self.server = kubeconfig_field(text, "server")
        self.ca_b64 = kubeconfig_field(text, "certificate-authority-data")
        url = re.match(r"https://([^:/]+):(\d+)", self.server)
        expect(url is not None, f"unexpected server URL {self.server}")
        self.host, self.port = url.group(1), int(url.group(2))
        expect(self.host in ("127.0.0.1", "localhost", "::1"), f"live mode only talks to loopback, not {self.host}")
        ca = work.write_secret("api/ca.crt", base64.b64decode(self.ca_b64))
        cert = work.write_secret("api/admin.crt", base64.b64decode(kubeconfig_field(text, "client-certificate-data")))
        key = work.write_secret("api/admin.key", base64.b64decode(kubeconfig_field(text, "client-key-data")))
        self.ctx = ssl.create_default_context(cafile=str(ca))
        self.ctx.check_hostname = False  # loopback; the cluster CA itself stays pinned
        self.ctx.load_cert_chain(str(cert), str(key))

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx, timeout=30)
        try:
            data = json.dumps(body).encode() if body is not None else None
            hdrs = {"Accept": "application/json"}
            if data is not None:
                hdrs["Content-Type"] = "application/json"
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            try:
                return resp.status, json.loads(raw) if raw else {}
            except ValueError:
                return resp.status, {"raw": raw[:200].decode(errors="replace")}
        finally:
            conn.close()

    def get(self, path: str) -> dict:
        code, obj = self.call("GET", path)
        expect(code == 200, f"GET {path}: {code} {obj}")
        return obj

    def create(self, path: str, body: dict) -> dict:
        code, obj = self.call("POST", path, body)
        expect(code in (200, 201, 409), f"POST {path}: {code} {obj}")
        return obj


MANIFEST_PATHS = {
    "Namespace": "/api/v1/namespaces",
    "ServiceAccount": "/api/v1/namespaces/{ns}/serviceaccounts",
    "ClusterRole": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
    "ClusterRoleBinding": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
}


def read_only_kubeconfig(api: Api, token: str) -> str:
    return (
        "apiVersion: v1\nkind: Config\n"
        f"clusters:\n- name: shadow\n  cluster:\n    server: {api.server}\n"
        f"    certificate-authority-data: {api.ca_b64}\n"
        f"users:\n- name: {SHADOW_SA}\n  user:\n    token: {token}\n"
        f"contexts:\n- name: shadow\n  context:\n    cluster: shadow\n    user: {SHADOW_SA}\n"
        "current-context: shadow\n"
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for(desc: str, fn, timeout: float, server: subprocess.Popen | None = None):
    deadline = time.monotonic() + timeout
    last: object = None
    while time.monotonic() < deadline:
        if server is not None:
            expect(server.poll() is None, f"server exited (rc={server.poll()}) while waiting for {desc}")
        try:
            last = fn()
            if last:
                return last
        except (OSError, GateFailure, http.client.HTTPException) as e:
            last = e
        time.sleep(0.5)
    raise GateFailure(f"timed out waiting for {desc} (last: {last})")


def workload(ns: str) -> tuple[dict, dict]:
    labels = {"app": "web"}
    dep = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": ns},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "containers": [
                        {"name": "web", "image": "registry.invalid/shadow/web:1", "ports": [{"name": "http", "containerPort": 8080}]}
                    ]
                },
            },
        },
    }
    svc = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "web", "namespace": ns},
        "spec": {"selector": labels, "ports": [{"name": "http", "port": 80, "targetPort": "http"}]},
    }
    return dep, svc


def cluster_fingerprint(api: Api) -> dict[str, str]:
    fp: dict[str, str] = {}
    for path in (
        f"/apis/apps/v1/namespaces/{E2E_NS}/deployments",
        f"/apis/apps/v1/namespaces/{E2E_NS}/replicasets",
        f"/api/v1/namespaces/{E2E_NS}/pods",
        f"/apis/discovery.k8s.io/v1/namespaces/{E2E_NS}/endpointslices",
    ):
        for item in api.get(path).get("items") or []:
            md = item.get("metadata") or {}
            fp[f"{path}/{md.get('name')}"] = f"{md.get('uid')}@{md.get('resourceVersion')}"
    return fp


def converged(api: Api) -> bool:
    d = api.get(f"/apis/apps/v1/namespaces/{E2E_NS}/deployments/web")
    st, spec = d.get("status") or {}, d.get("spec") or {}
    if st.get("observedGeneration", 0) < (d.get("metadata") or {}).get("generation", 1):
        return False
    if st.get("replicas") != spec.get("replicas") or st.get("updatedReplicas") != spec.get("replicas"):
        return False
    slices = api.get(
        f"/apis/discovery.k8s.io/v1/namespaces/{E2E_NS}/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dweb"
    ).get("items") or []
    eps = [e for s in slices for e in (s.get("endpoints") or [])]
    return len(eps) == spec.get("replicas")


def settled(api: Api, quiet: float = 3.0) -> bool:
    a = cluster_fingerprint(api)
    time.sleep(quiet)
    return a == cluster_fingerprint(api) and converged(api)


# ---------------------------------------------------------------------------
# Shadow invocations
# ---------------------------------------------------------------------------


class ShadowRun:
    def __init__(self, rc: int, obj: dict, file_obj: dict | None, stderr: str, seq0: int, seq1: int) -> None:
        self.rc, self.obj, self.file_obj, self.stderr = rc, obj, file_obj, stderr
        self.seq0, self.seq1 = seq0, seq1


def run_shadow(rustkube: Path, work: PrivateWorkdir, name: str, kubeconfig: Path, extra: list[str], timeout: float) -> ShadowRun:
    report = work.confine(f"reports/{name}.json")
    report.parent.mkdir(mode=0o700, exist_ok=True)
    cmd = [
        str(rustkube),
        "controller-manager",
        "--shadow-read-only",
        "--kubeconfig",
        str(kubeconfig),
        "--report",
        str(report),
        "-o",
        "json",
        *extra,
    ]
    log(f"shadow run {name}: {' '.join(cmd[1:])}")
    proc = spawn(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, "TMPDIR": str(work.path)})
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_group(proc)
        raise GateFailure(f"shadow run {name} timed out after {timeout}s") from None
    text = out.decode(errors="replace").strip()
    try:
        obj = json.loads(text)
    except ValueError:
        raise GateFailure(f"shadow run {name}: stdout is not one JSON object (rc={proc.returncode}): {text[:400]} {err[-800:]!r}") from None
    file_obj = json.loads(report.read_text(encoding="utf-8")) if report.is_file() else None
    return ShadowRun(proc.returncode, obj, file_obj, err.decode(errors="replace"), 0, 0)


def check_run(r: ShadowRun, name: str, *, want_rc: int, want_zero_diff: bool) -> None:
    expect(r.file_obj == r.obj, f"{name}: --report file and stdout disagree")
    errs = report_errors(r.obj, r.rc, want_zero_diff=want_zero_diff)
    expect(not errs, f"{name}: " + "; ".join(errs))
    expect(r.rc == want_rc, f"{name}: exit {r.rc}, want {want_rc}: {json.dumps(r.obj)[:1500]} {r.stderr[-800:]}")


def audit_lines(path: Path, seq0: int, seq1: int) -> list[str]:
    out = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            seq = int(json.loads(raw).get("seq", 0))
        except ValueError:
            continue
        if seq0 < seq <= seq1:
            out.append(raw)
    return out


def last_seq(path: Path) -> int:
    seq = 0
    if path.is_file():
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                seq = max(seq, int(json.loads(raw).get("seq", 0)))
            except ValueError:
                continue
    return seq


def admin_username(api: Api) -> str:
    code, obj = api.call(
        "POST",
        "/apis/authentication.k8s.io/v1/selfsubjectreviews",
        {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"},
    )
    user = (((obj.get("status") or {}).get("userInfo")) or {}).get("username") if code in (200, 201) else None
    expect(user, f"cannot learn the admin username (SelfSubjectReview -> {code} {obj})")
    return str(user)


def server_argv(rustkube: Path, data: Path, audit: Path, port: int) -> list[str]:
    return dogfood_server.server_command(rustkube) + [
        "--single-node", "--fake-runtime", "--no-proxy",
        "--data-dir", str(data), "--bind-addr", f"127.0.0.1:{port}", "--advertise-host", "127.0.0.1",
        "--metrics-bind-addr", f"127.0.0.1:{free_port()}", "--node-name", "shadow-node",
        "--wal-fdatasync", "--allow-volatile-wal", "--audit-log", str(audit),
    ]


def live(bin_dir: Path, work: PrivateWorkdir, settle: str, measure: str) -> list[str]:
    rustkube = bin_dir / "rustkube"
    for b in (rustkube, bin_dir / "rustkube-server-single"):
        expect(b.is_file() and os.access(b, os.X_OK), f"missing shipped binary {b}")
    data = work.confine("server")
    audit = work.confine("server-audit.jsonl")
    server_log = work.confine("server.log")
    port = free_port()
    try:
        cmd = server_argv(rustkube, data, audit, port)
    except dogfood_server.ProbeError as exc:
        raise GateFailure(str(exc)) from exc
    log(f"starting shipped server: {' '.join(cmd[1:])}")
    with open_private(server_log) as logf:
        server = spawn(cmd, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT)
    admin_kc = data / "admin.kubeconfig"
    try:
        return _live_checks(rustkube, work, server, admin_kc, audit, settle, measure)
    except GateFailure as e:
        tail = server_log.read_text(encoding="utf-8", errors="replace")[-2500:]
        raise GateFailure(f"{e}\n--- server log tail ---\n{tail}") from None


def _live_checks(rustkube: Path, work: PrivateWorkdir, server: subprocess.Popen, admin_kc: Path, audit: Path, settle: str, measure: str) -> list[str]:
    passed: list[str] = []
    wait_for("admin kubeconfig", lambda: admin_kc.is_file() and admin_kc.stat().st_size > 0, 90, server)
    api = Api(work, admin_kc)
    wait_for("/readyz", lambda: api.call("GET", "/readyz")[0] == 200, 90, server)
    docs = parse_manifest(RBAC_YAML.read_text(encoding="utf-8"))
    expect(not manifest_problems(docs), manifest_problems(docs))
    for d in docs:
        ns = (d.get("metadata") or {}).get("namespace", "")
        api.create(MANIFEST_PATHS[d["kind"]].format(ns=ns), d)
    tok = api.create(
        f"/api/v1/namespaces/{SHADOW_NS}/serviceaccounts/{SHADOW_SA}/token",
        {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 3600}},
    )
    token = (tok.get("status") or {}).get("token")
    expect(token, f"TokenRequest returned no token: {tok}")
    ro_kc = work.write_secret("kubeconfigs/read-only.kubeconfig", read_only_kubeconfig(api, token))
    passed.append("rbac-readonly.yaml applied; read-only ServiceAccount token minted")

    api.create("/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": E2E_NS}})
    dep, svc = workload(E2E_NS)
    api.create(f"/apis/apps/v1/namespaces/{E2E_NS}/deployments", dep)
    api.create(f"/api/v1/namespaces/{E2E_NS}/services", svc)
    wait_for("Deployment + EndpointSlice converged by the server's own controllers", lambda: converged(api), 120, server)
    wait_for("cluster settled", lambda: settled(api), 60, server)
    passed.append("server converged Deployment web (2 replicas) and its EndpointSlice")
    admin_user = admin_username(api)
    window = ["--settle", settle, "--measure", measure, "--sync-timeout", f"{int(SYNC_TIMEOUT_S)}s"]
    timeout = shadow_timeout(parse_duration(settle), parse_duration(measure))

    # 1. Read-only identity: zero-diff with positive evidence, preflight read-only
    #    (access reviews + one rules review per namespace), audit shows reads only.
    s0 = last_seq(audit)
    r = run_shadow(rustkube, work, "read-only", ro_kc, window, timeout)
    time.sleep(1.0)
    s1 = last_seq(audit)
    check_run(r, "read-only", want_rc=0, want_zero_diff=True)
    ev = evidence_errors(r.obj, min_window_s=parse_duration(measure))
    expect(not ev, f"read-only: no positive evidence: {ev}")
    pre = r.obj.get("rbac_preflight") or {}
    swept = sorted(x.get("namespace") for x in pre.get("rules_reviews") or [])
    expect({SHADOW_NS, E2E_NS} <= set(swept), f"rules reviews skipped namespaces: {swept}")
    want_posts = PREFLIGHT_ACCESS_REVIEWS + len(swept)
    expect(pre.get("access_review_posts") == want_posts, f"preflight posts {pre.get('access_review_posts')} != {want_posts}")
    reads, reviews, bad = audit_check(audit_lines(audit, s0, s1), SHADOW_USER, allow_reviews=True)
    expect(not bad, f"read-only identity sent non-read requests: {bad}")
    expect(reviews == want_posts, f"audit shows {reviews} access / rules reviews, report says {want_posts}")
    expect(reads > 0, "audit shows no reads by the shadow identity")
    passed.append(f"read-only shadow: zero-diff, preflight read-only ({len(swept)} namespaces swept), audit: {reads} reads + {reviews} reviews, 0 writes")

    # 2. Over-privileged (admin) identity: refused by the preflight, nothing started.
    s0 = last_seq(audit)
    r = run_shadow(rustkube, work, "admin-refused", admin_kc, window, timeout)
    time.sleep(1.0)
    s1 = last_seq(audit)
    check_run(r, "admin-refused", want_rc=EXIT_REFUSED, want_zero_diff=False)
    expect((r.obj.get("error") or {}).get("kind") == "refused", f"not refused: {r.obj}")
    expect((r.obj.get("rbac_preflight") or {}).get("writes_denied") is False, "refusal without a write-allowed check")
    reads, reviews, bad = audit_check(audit_lines(audit, s0, s1), admin_user, allow_reviews=True)
    expect(not bad and reads == 0, f"refused run still talked to the API: reads={reads} bad={bad}")
    passed.append(f"admin identity refused by the RBAC preflight (exit 4) after {reviews} access reviews, no controller started")

    # 3. Over-privileged token with the preflight OFF: the client gate alone holds.
    s0 = last_seq(audit)
    r = run_shadow(rustkube, work, "admin-gate-only", admin_kc, [*window, "--rbac-preflight", "off"], timeout)
    time.sleep(1.0)
    s1 = last_seq(audit)
    check_run(r, "admin-gate-only", want_rc=0, want_zero_diff=True)
    reads, reviews, bad = audit_check(audit_lines(audit, s0, s1), admin_user, allow_reviews=False)
    expect(not bad and reviews == 0, f"over-privileged token sent non-read requests: {bad}")
    passed.append(f"admin token with --rbac-preflight=off: zero-diff, audit: {reads} reads and 0 non-read requests")
    return passed


def target(rustkube: Path, work: PrivateWorkdir, kubeconfig: Path, settle: str, measure: str, min_window: str | None) -> list[str]:
    expect(kubeconfig.is_file(), f"--target-kubeconfig {kubeconfig} is not a file")
    settle_s, measure_s = parse_duration(settle), parse_duration(measure)
    min_window_s = parse_duration(min_window) if min_window else measure_s
    expect(measure_s >= min_window_s, f"--measure {measure} is shorter than --min-window {min_window}")
    timeout = shadow_timeout(settle_s, measure_s)
    log(f"target run: settle {settle_s:.0f}s + measure {measure_s:.0f}s, timeout {timeout:.0f}s")
    extra = ["--settle", settle, "--measure", measure, "--sync-timeout", f"{int(SYNC_TIMEOUT_S)}s", "--rbac-preflight", "required"]
    r = run_shadow(rustkube, work, "target", kubeconfig, extra, timeout)
    check_run(r, "target", want_rc=0, want_zero_diff=True)
    ev = evidence_errors(r.obj, min_window_s=min_window_s)
    expect(not ev, f"target: no positive evidence: {ev}")
    writes = {k: v.get("intended_writes") for k, v in (r.obj.get("controllers") or {}).items()}
    return [f"target cluster: zero-diff over {r.obj.get('elapsed_ms', 0) / 1000:.0f}s, {r.obj['gate']['reads_forwarded']} reads, observed {r.obj.get('observed')}, intended writes {json.dumps(writes)}"]


# ---------------------------------------------------------------------------
# Self-test (offline)
# ---------------------------------------------------------------------------


def _report(verdict: str, divs: dict[str, list[dict]] | None = None, **over) -> dict:
    ctrls = {}
    for c in CONTROLLERS:
        d = (divs or {}).get(c, [])
        ctrls[c] = {
            "reconciles": 4,
            "warmup_reconciles": 1,
            "measure_reconciles": 3,
            "reconcile_errors": 0,
            "intended_writes": len(d),
            "converged": 0,
            "diverged": len(d),
            "divergences": d,
        }
    rep = {
        "schema": REPORT_SCHEMA,
        "mode": "shadow-read-only",
        "verdict": verdict,
        "total_divergences": sum(len(v) for v in (divs or {}).values()),
        "reconcile_errors": 0,
        "settle_ms": 5000,
        "measure_ms": 8000,
        "elapsed_ms": 14000,
        "gate": {"reads_forwarded": 10, "mutations_blocked": 0, "mutations_forwarded": 0, "access_reviews_forwarded": 0, "blocked": []},
        "rbac_preflight": None,
        "observed": {"deployments": 1, "replicasets": 1, "pods": 2, "endpointslices": 1},
        "controllers": ctrls,
        "errors": [],
    }
    rep.update(over)
    return rep


def _warmup_only_report() -> dict:
    """A clean zero-diff report whose endpointslice controller only reconciled while warming up."""
    rep = _report("zero-diff", rbac_preflight=_preflight())
    rep["controllers"]["endpointslice"].update(reconciles=5, warmup_reconciles=5, measure_reconciles=0)
    return rep


def _preflight(**over) -> dict:
    pre = {
        "checks": [],
        "rules_reviews": [{"namespace": "default", "incomplete": False, "evaluation_error": "", "write_grants": []}],
        "reads_allowed": True,
        "writes_denied": True,
        "access_review_posts": PREFLIGHT_ACCESS_REVIEWS + 1,
    }
    pre.update(over)
    return pre


def _self_test_rbac() -> None:
    text = RBAC_YAML.read_text(encoding="utf-8")
    expect(lint_rbac_yaml(text) == [], f"shipped manifest not lint-clean: {lint_rbac_yaml(text)}")
    docs = parse_manifest(text)
    expect(manifest_problems(docs) == [], manifest_problems(docs))
    role = docs[2]
    expect(all(r["verbs"] == list(READ_VERBS) for r in role["rules"]), role)
    for w in WRITE_VERBS:
        expect(f'"{w}"' not in text, f"write verb {w} in manifest")
    bad = text.replace('verbs: ["get", "list", "watch"]', 'verbs: ["get", "list", "watch", "patch"]', 1)
    expect(len(lint_rbac_yaml(bad)) == 1, lint_rbac_yaml(bad))
    block = "rules:\n- apiGroups:\n  - apps\n  resources:\n  - '*'\n  verbs:\n  - list\n  - delete\naggregationRule:\n  x: []\nroleRef:\n  name: cluster-admin\n"
    probs = "\n".join(lint_rbac_yaml(block))
    for needle in ("'delete'", "wildcard resources", "aggregationRule", "cluster-admin"):
        expect(needle in probs, f"lint missed {needle}: {probs}")
    proxied = text.replace('resources: ["endpointslices"]', 'resources: ["endpointslices", "nodes/proxy", "pods/*"]')
    expect(len(lint_rbac_yaml(proxied)) == 2, f"exec/proxy resources not linted: {lint_rbac_yaml(proxied)}")
    widened = text.replace('resources: ["endpointslices"]', 'resources: ["endpointslices", "secrets"]')
    expect(manifest_problems(parse_manifest(widened)), "extra resource not flagged")
    _self_test_rbac_wrapped(text)


def _self_test_rbac_wrapped(text: str) -> None:
    """Wrapped/multi-line flow lists are read; unmodelled YAML fails closed (mirror of rbac.rs tests)."""
    read = 'verbs: ["get", "list", "watch"]'

    def swap(old: str, new: str) -> list[str]:
        expect(old in text, old)
        return lint_rbac_yaml(text.replace(old, new, 1))

    p = swap(read, "verbs: [\n    get,  # read\n    'list',\n    \"watch\"\n  ]")
    expect(p == [], f"wrapped read-only list flagged: {p}")
    p = swap('resources: ["endpointslices"]', "resources: [\n    endpointslices,\n    pods/exec\n  ]")
    expect(len(p) == 1 and p[0].startswith("line 33:") and "'pods/exec'" in p[0], f"wrapped pods/exec missed: {p}")
    p = swap(read, "verbs: [get,\n    create, list,\n    watch]")
    expect(len(p) == 1 and "'create'" in p[0], f"wrapped create missed: {p}")
    for new, needle in (
        ("verbs:\n    [get,\n     delete]", "'delete'"),
        ("verbs: [[get], [\n    patch]]", "'patch'"),
        ("verbs: [get\n    list]", "'get list'"),
        ("verbs: [get, \"x #y\", '*']", "wildcard verbs"),
        ("verbs:\n  - get\n  - [\n    update]", "'update'"),
        ('"verbs": [get, deletecollection]', "'deletecollection'"),
    ):
        p = swap(read, new)
        expect(any(needle in m for m in p), f"{new!r}: lint missed {needle}: {p}")
    for new in (
        "verbs: [get,\n    create",
        "verbs: {create: true}",
        "verbs: [{create: true}]",
        "verbs: &v [get]",
        "verbs: *v",
        "verbs: !!seq [get]",
        "verbs: >\n    create",
        "verbs: |\n    create",
        'verbs: ["cr\\x65ate"]',
        "verbs: ['get\n    ']",
        "verbs: [get: create]",
        "verbs: [get] [create]",
        "verbs: create",
        "verbs:\n    create",
        "? verbs\n  : [create]",
        "verbs:\n  - - create",
    ):
        p = swap(read, new)
        expect(any("fails closed" in m for m in p), f"{new!r} passed the lint: {p}")


def _self_test_reports() -> None:
    expect(report_errors(_report("zero-diff"), 0, want_zero_diff=True) == [], "clean report rejected")
    expect(report_errors(_report("zero-diff"), 1, want_zero_diff=True), "exit-code mismatch missed")
    div = {"replicaset": [{"kind": "pod-count", "object": "v1/pods/a/owner=web-1"}], "endpointslice": [{"kind": "endpoints", "object": "x/service=web"}]}
    diverged = _report("diverged", div)
    expect(report_errors(diverged, 1, want_zero_diff=False) == [], report_errors(diverged, 1, want_zero_diff=False))
    errs = " ".join(report_errors(diverged, 1, want_zero_diff=True))
    expect("expected zero-diff" in errs and "pod-count" in errs and "endpoints" in errs, errs)
    expect(set(divergence_summary(diverged)) == {"replicaset", "endpointslice"}, divergence_summary(diverged))
    lying = _report("zero-diff", div)
    expect(report_errors(lying, 0, want_zero_diff=False), "zero-diff verdict with divergences accepted")
    wrong_total = _report("diverged", div, total_divergences=1)
    expect(report_errors(wrong_total, 1, want_zero_diff=False), "total mismatch accepted")
    leaked = _report("zero-diff", gate={"mutations_forwarded": 1, "mutations_blocked": 0})
    expect(any("ZERO-WRITE" in e for e in report_errors(leaked, 0, want_zero_diff=False)), "forwarded mutation accepted")
    blocked = _report("zero-diff", gate={"mutations_forwarded": 0, "mutations_blocked": 2})
    expect(report_errors(blocked, 0, want_zero_diff=False), "refused mutations with a zero-diff verdict accepted")
    over = _report("zero-diff", rbac_preflight={"reads_allowed": True, "writes_denied": False})
    expect(report_errors(over, 0, want_zero_diff=False), "over-privileged identity with a zero-diff verdict accepted")
    incomplete = _report("incomplete", errors=["measure: boom"])
    expect(report_errors(incomplete, 3, want_zero_diff=False) == [], "incomplete report rejected")
    # Astra R1 P1 #3: failed reconciles (even with zero intents) are never zero-diff.
    failed = _report("zero-diff", reconcile_errors=2)
    failed["controllers"]["replicaset"]["reconcile_errors"] = 2
    expect(any("failed reconcile" in e for e in report_errors(failed, 0, want_zero_diff=False)), "reconcile errors with a zero-diff verdict accepted")
    failed_inc = dict(failed, verdict="incomplete")
    expect(report_errors(failed_inc, 3, want_zero_diff=False) == [], report_errors(failed_inc, 3, want_zero_diff=False))
    for kind, code in FAILURE_EXIT.items():
        f = {"ok": False, "error": {"kind": kind, "exit_code": code}}
        expect(report_errors(f, code, want_zero_diff=False) == [], f"{kind} failure rejected")
        expect(report_errors(f, 0, want_zero_diff=False), f"{kind} failure with exit 0 accepted")
        expect(report_errors(f, code, want_zero_diff=True), f"{kind} failure accepted as zero-diff")
    expect(report_errors({"schema": "x"}, 0, want_zero_diff=False), "foreign JSON accepted")


def _self_test_evidence() -> None:
    """Astra R1 P1 #5: blind / empty / preflight-less runs are never a PASS; long windows are supported."""
    good = _report("zero-diff", rbac_preflight=_preflight())
    expect(evidence_errors(good, min_window_s=8.0) == [], evidence_errors(good, min_window_s=8.0))
    blank = {k: v for k, v in good.items() if k not in ("observed", "reconcile_errors", "elapsed_ms")}
    blank["gate"] = dict(good["gate"], reads_forwarded=0)
    blank["rbac_preflight"] = None
    blank["controllers"] = {}
    errs = " ".join(evidence_errors(blank))
    for needle in ("no RBAC preflight", "zero reads", "zero observations", "reconcile_errors", "controllers", "run lasted"):
        expect(needle in errs, f"empty report: {needle!r} not flagged: {errs}")
    cases = {
        "no-preflight": _report("zero-diff"),
        "writes-allowed": _report("zero-diff", rbac_preflight=_preflight(writes_denied=False)),
        "no-namespace-sweep": _report("zero-diff", rbac_preflight=_preflight(rules_reviews=[])),
        "few-reviews": _report("zero-diff", rbac_preflight=_preflight(access_review_posts=58)),
        "zero-reads": _report("zero-diff", rbac_preflight=_preflight(), gate=dict(good["gate"], reads_forwarded=0)),
        "zero-observations": _report("zero-diff", rbac_preflight=_preflight(), observed={"deployments": 0, "replicasets": 0, "pods": 0, "endpointslices": 0}),
        "reconcile-errors": _report("zero-diff", rbac_preflight=_preflight(), reconcile_errors=1),
        "missing-reconcile-errors": {k: v for k, v in good.items() if k != "reconcile_errors"},
        "missing-controller": _report("zero-diff", rbac_preflight=_preflight(), controllers={c: v for c, v in good["controllers"].items() if c != "replicaset"}),
        "idle-controller": _report("zero-diff", rbac_preflight=_preflight(), controllers=dict(good["controllers"], deployment=dict(good["controllers"]["deployment"], reconciles=0, warmup_reconciles=0, measure_reconciles=0))),
        # Astra R2 P1 #2: warm-up activity alone (measure phase idle) is no evidence.
        "warmup-only-controller": _warmup_only_report(),
        "no-measure-split": _report("zero-diff", rbac_preflight=_preflight(), controllers=dict(good["controllers"], replicaset={k: v for k, v in good["controllers"]["replicaset"].items() if k not in ("warmup_reconciles", "measure_reconciles")})),
        "warmup-errors": _report("zero-diff", rbac_preflight=_preflight(), reconcile_errors=1, controllers=dict(good["controllers"], deployment=dict(good["controllers"]["deployment"], reconcile_errors=1))),
        "short-run": _report("zero-diff", rbac_preflight=_preflight(), elapsed_ms=100),
        "failure-object": {"ok": False, "error": {"kind": "error", "exit_code": 3}},
    }
    for name, rep in cases.items():
        expect(evidence_errors(rep), f"{name} report accepted as evidence")
    idle = " ".join(evidence_errors(cases["warmup-only-controller"]))
    expect("never reconciled during the measure phase: ['endpointslice']" in idle, f"warm-up-only controller not flagged: {idle}")
    week = 7 * 24 * 3600.0
    expect(evidence_errors(good, min_window_s=week), "8s run accepted for a 7-day window")
    long_run = _report("zero-diff", rbac_preflight=_preflight(), settle_ms=30000, measure_ms=int(week * 1000), elapsed_ms=int(week * 1000) + 45000)
    expect(evidence_errors(long_run, min_window_s=week) == [], evidence_errors(long_run, min_window_s=week))
    for v, secs in (("500ms", 0.5), ("30s", 30.0), ("2m", 120.0), ("168h", week), ("7", 7.0)):
        expect(parse_duration(v) == secs, f"parse_duration({v!r}) = {parse_duration(v)} != {secs}")
    for bad in ("7d", "x", "", "-1s", "1.5h"):
        try:
            parse_duration(bad)
        except GateFailure:
            continue
        raise GateFailure(f"parse_duration({bad!r}) accepted")
    t = shadow_timeout(parse_duration("30s"), parse_duration("168h"))
    expect(t > week + 30 and t >= week + 30 + 2 * SYNC_TIMEOUT_S, f"7-day timeout {t} does not cover the run")
    expect(shadow_timeout(0.0, 8 * 3600.0) > 8 * 3600.0, "timeout capped below the duration")
    expect(shadow_timeout(5.0, 8.0) == 5 + 8 + 2 * SYNC_TIMEOUT_S + TIMEOUT_GRACE_S, "short-run timeout model changed")
    expect(
        WRITE_TARGETS == 45 and PREFLIGHT_ACCESS_REVIEWS == 7 * 3 + 45 * 5 + 6 * 3,
        "preflight mirror drifted from rbac::WRITE_PROBES / EXEC_PROXY_SUBRESOURCES",
    )
    for res in ("nodes/proxy", "pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "services/proxy", "*", "nodes/*", "pods/*", "services/*", "*/proxy", "*/*"):
        expect(covers_exec_proxy("", res) and covers_exec_proxy("*", res), f"{res} not exec/proxy")
    for res in ("nodes", "pods", "pods/log", "pods/status", "nodes/status", "deployments/*"):
        expect(not covers_exec_proxy("", res), f"{res} flagged exec/proxy")
    expect(not covers_exec_proxy("apps", "*"), "apps/* flagged exec/proxy")


def _self_test_audit() -> None:
    lines = [
        json.dumps({"seq": 1, "user": {"username": SHADOW_USER}, "verb": "list", "apiGroup": "", "resource": "pods"}),
        json.dumps({"seq": 2, "user": {"username": SHADOW_USER}, "verb": "watch", "apiGroup": "apps", "resource": "replicasets"}),
        json.dumps({"seq": 3, "user": {"username": SHADOW_USER}, "verb": "create", "apiGroup": "authorization.k8s.io", "resource": "selfsubjectaccessreviews"}),
        json.dumps({"seq": 4, "user": {"username": "system:kube-controller-manager"}, "verb": "update", "resource": "replicasets"}),
        "",
    ]
    expect(audit_check(lines, SHADOW_USER, allow_reviews=True) == (2, 1, []), audit_check(lines, SHADOW_USER, allow_reviews=True))
    rules = json.dumps({"seq": 6, "user": {"username": SHADOW_USER}, "verb": "create", "apiGroup": "authorization.k8s.io", "resource": "selfsubjectrulesreviews"})
    expect(audit_check([*lines, rules], SHADOW_USER, allow_reviews=True) == (2, 2, []), "rules review not counted as a review")
    r, v, bad = audit_check(lines, SHADOW_USER, allow_reviews=False)
    expect(r == 2 and v == 0 and len(bad) == 1, "access review accepted with reviews disallowed")
    write = json.dumps({"seq": 5, "user": {"username": SHADOW_USER}, "verb": "create", "apiGroup": "", "resource": "pods", "path": "/api/v1/namespaces/a/pods"})
    expect(len(audit_check([*lines, write], SHADOW_USER, allow_reviews=True)[2]) == 1, "pod create by the shadow identity missed")


def _self_test_workdir() -> None:
    base = Path(tempfile.mkdtemp(prefix="rk-shadow-selftest-"))
    try:
        mark = len(_CLEANUPS)
        w = PrivateWorkdir(str(base))
        expect(w.path.parent == base.resolve() and stat.S_IMODE(os.stat(w.path).st_mode) == 0o700, "workdir placement/mode")
        p = w.write_secret("kubeconfigs/ro.kubeconfig", "token: abc\n")
        expect(stat.S_IMODE(os.stat(p).st_mode) == 0o600, "secret mode")
        for escape in ("../outside", "/etc/passwd", "a/../../x"):
            try:
                w.confine(escape)
            except GateFailure:
                continue
            raise GateFailure(f"confine({escape!r}) did not refuse")
        try:
            w.write_secret("kubeconfigs/ro.kubeconfig", "again")
            raise GateFailure("secret overwrite not refused")
        except FileExistsError:
            pass
        os.symlink("/etc", w.path / "link-out")
        expect(any("symlink out" in b for b in w.audit_permissions()), "escaping symlink not flagged")
        os.unlink(w.path / "link-out")
        (w.path / "loose").write_text("x")
        os.chmod(w.path / "loose", 0o644)
        expect(any("group/other" in b for b in w.audit_permissions()), "loose permissions not flagged")
        os.chmod(w.path / "loose", 0o600)
        expect(w.audit_permissions() == [], w.audit_permissions())
        while len(_CLEANUPS) > mark:
            _CLEANUPS.pop()()
        expect(not w.path.exists(), "workdir survived cleanup")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _self_test_umask() -> None:
    """Astra R1 P1 #6: under a default umask 022, every artifact the live gate creates (its own
    server log, files and dirs written by child processes) still passes audit_permissions."""
    prev = os.umask(0o022)
    base = Path(tempfile.mkdtemp(prefix="rk-shadow-umask-"))
    try:
        mark = len(_CLEANUPS)
        child = "import os; open('child.out', 'w').write('x'); os.mkdir('child-dir'); open('child-dir/f', 'w').write('y')"
        # Control: without hardening the same child leaks 0644 / 0755 artifacts.
        w0 = PrivateWorkdir(str(base))
        subprocess.run([sys.executable, "-c", child], cwd=w0.path, check=True)
        expect(w0.audit_permissions(), "control: umask 022 artifacts not flagged")
        # The gate's path: umask hardened before any artifact or child exists.
        expect(harden_umask() == 0o022, "umask was not 022 before hardening")
        w = PrivateWorkdir(str(base))
        with open_private(w.confine("server.log")) as f:
            f.write(b"log\n")
        w.write_secret("kubeconfigs/ro.kubeconfig", "token: abc\n")
        w.confine("reports").mkdir(mode=0o700)
        proc = spawn([sys.executable, "-c", child], cwd=w.path, stdin=subprocess.DEVNULL)
        expect(proc.wait(timeout=60) == 0, "artifact child failed")
        expect(stat.S_IMODE(os.stat(w.confine("server.log")).st_mode) == 0o600, "server.log not 0600")
        expect(w.audit_permissions() == [], f"live-gate artifacts under umask 022: {w.audit_permissions()}")
        try:
            open_private(w.confine("server.log"))
            raise GateFailure("open_private reused an existing file")
        except FileExistsError:
            pass
        while len(_CLEANUPS) > mark:
            _CLEANUPS.pop()()
    finally:
        os.umask(prev)
        shutil.rmtree(base, ignore_errors=True)


def _interpreter_flags() -> list[str]:
    flags = ["-O"] * min(sys.flags.optimize, 2)
    if sys.flags.dont_write_bytecode:
        flags.insert(0, "-B")
    return flags


def _sigterm_child() -> int:
    install_signal_handlers()
    try:
        w = PrivateWorkdir()
        w.write_secret("kubeconfigs/token.kubeconfig", "token: secret\n")
        sleeper = spawn([sys.executable, "-c", "import time; time.sleep(120)"], stdin=subprocess.DEVNULL)
        print(json.dumps({"workdir": str(w.path), "pid": sleeper.pid}), flush=True)
        time.sleep(120)
        return 1
    except Interrupted as e:
        errs = run_cleanups()
        return 1 if errs else 128 + e.signum


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        st = Path(f"/proc/{pid}/stat").read_text()
        return st.rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


def _self_test_sigterm() -> None:
    cmd = [sys.executable, *_interpreter_flags(), str(Path(__file__).resolve()), "--self-test-sigterm-child"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        line = proc.stdout.readline()
        expect(line, f"child printed nothing: {proc.stderr.read() if proc.poll() is not None else ''}")
        info = json.loads(line)
        workdir, pid = Path(info["workdir"]), int(info["pid"])
        expect(workdir.is_dir() and _pid_alive(pid), "child state not set up")
        expect(Path(tempfile.gettempdir()).resolve() in workdir.resolve().parents, f"workdir {workdir} not under TMPDIR")
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=30)
        expect(rc == 128 + signal.SIGTERM, f"SIGTERM exit {rc} != 143: {proc.stderr.read()}")
        expect(not workdir.exists(), f"workdir {workdir} survived SIGTERM")
        deadline = time.monotonic() + 10
        while _pid_alive(pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        expect(not _pid_alive(pid), f"child process {pid} survived SIGTERM")
    finally:
        if proc.poll() is None:
            kill_group(proc)


# A stand-in `rustkube` for the target entry point: answers with the JSON report in
# $RK_SHADOW_FAKE_REPORT (stdout + --report file, exit $RK_SHADOW_FAKE_RC) and, like a real
# child log, creates $RK_SHADOW_FAKE_LOG with default permissions (mode decided by the umask the
# harness hands its children).
_FAKE_RUSTKUBE = """#!{exe} -I
import os, sys
args = sys.argv[1:]
text = os.environ["RK_SHADOW_FAKE_REPORT"]
with open(args[args.index("--report") + 1], "w") as f:
    f.write(text)
with open(os.environ["RK_SHADOW_FAKE_LOG"], "w") as f:
    f.write(" ".join(args))
print(text, flush=True)
sys.exit(int(os.environ.get("RK_SHADOW_FAKE_RC", "0")))
"""


def _run_target_main(base: Path, name: str, report: dict, *, umask: int = 0o022) -> tuple[int, str, Path]:
    """Runs THIS script's real main() in --target-kubeconfig mode (a subprocess started under
    `umask`) against the fake rustkube; returns (exit code, stdout + stderr, fake child log path)."""
    fake = base / "bin" / "rustkube"
    if not fake.exists():
        fake.parent.mkdir(mode=0o700, exist_ok=True)
        fake.write_text(_FAKE_RUSTKUBE.format(exe=sys.executable), encoding="utf-8")
        os.chmod(fake, 0o700)
        (base / "ro.kubeconfig").write_text("apiVersion: v1\nkind: Config\n", encoding="utf-8")
    child_log = base / f"{name}.child.log"
    tmp = base / f"{name}.tmp"
    tmp.mkdir(mode=0o700)
    env = {
        **os.environ,
        "TMPDIR": str(tmp),
        "RK_SHADOW_FAKE_REPORT": json.dumps(report),
        "RK_SHADOW_FAKE_LOG": str(child_log),
        "RK_SHADOW_FAKE_RC": str(VERDICT_EXIT.get(report.get("verdict"), 3)),
    }
    cmd = [
        sys.executable,
        *_interpreter_flags(),
        str(Path(__file__).resolve()),
        "--target-kubeconfig",
        str(base / "ro.kubeconfig"),
        "--rustkube",
        str(fake),
        "--settle",
        "5s",
        "--measure",
        "8s",
    ]
    prev = os.umask(umask)
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, timeout=120, check=False)
    finally:
        os.umask(prev)
    expect(not any(tmp.iterdir()), f"{name}: target run left {list(tmp.iterdir())} behind")
    return proc.returncode, proc.stdout + proc.stderr, child_log


def _self_test_target_entry() -> None:
    """Astra R2 P1 #3 (a): the REAL target entry point refuses a consistent zero-diff report that
    carries no positive evidence, and one whose controller only reconciled during warm-up."""
    base = Path(tempfile.mkdtemp(prefix="rk-shadow-target-"))
    try:
        good = _report("zero-diff", rbac_preflight=_preflight())
        rc, err, _ = _run_target_main(base, "good", good)
        expect(rc == 0 and f"{GATE}: PASS" in err, f"control: evidence-carrying report refused (rc={rc}): {err[-1500:]}")
        blind = _report(
            "zero-diff",
            settle_ms=0,
            measure_ms=0,
            elapsed_ms=0,
            gate=dict(good["gate"], reads_forwarded=0),
            observed={"deployments": 0, "replicasets": 0, "pods": 0, "endpointslices": 0},
            controllers={c: dict(v, reconciles=0, warmup_reconciles=0, measure_reconciles=0) for c, v in good["controllers"].items()},
        )
        expect(report_errors(blind, 0, want_zero_diff=True) == [], f"blind fixture must pass report_errors: {report_errors(blind, 0, want_zero_diff=True)}")
        rc, err, _ = _run_target_main(base, "blind", blind)
        expect(rc == 1 and "no positive evidence" in err, f"zero-evidence report passed the target entry point (rc={rc}): {err[-1500:]}")
        rc, err, _ = _run_target_main(base, "warmup-only", _warmup_only_report())
        expect(
            rc == 1 and "never reconciled during the measure phase" in err,
            f"warm-up-only report passed the target entry point (rc={rc}): {err[-1500:]}",
        )
    finally:
        shutil.rmtree(base, ignore_errors=True)


def _self_test_main_umask() -> None:
    """Astra R2 P1 #3 (b): main() itself hardens the umask before any artifact or child exists:
    started under umask 022, the child log the fake rustkube creates through main() is 0600."""
    base = Path(tempfile.mkdtemp(prefix="rk-shadow-main-umask-"))
    try:
        rc, err, child_log = _run_target_main(base, "umask", _report("zero-diff", rbac_preflight=_preflight()), umask=0o022)
        expect(child_log.is_file(), f"fake rustkube never ran through main() (rc={rc}): {err[-1500:]}")
        mode = stat.S_IMODE(os.stat(child_log).st_mode)
        expect(mode == 0o600, f"child artifact created through main() under umask 022 has mode {oct(mode)}, want 0o600")
        expect(rc == 0, f"main() under umask 022 failed (rc={rc}): {err[-1500:]}")
    finally:
        shutil.rmtree(base, ignore_errors=True)


def self_test() -> int:
    binary = Path("/opt/rk/bin/rustkube")
    dogfood_server.check_server_command(lambda: server_argv(binary, Path("data"), Path("audit"), 12345), binary)
    checks = (
        ("rbac-read-only-lint", _self_test_rbac),
        ("report-exit-code-agreement", _self_test_reports),
        ("positive-evidence-and-long-windows", _self_test_evidence),
        ("divergence-and-audit-detection", _self_test_audit),
        ("artifact-permissions-under-umask-022", _self_test_umask),
        ("private-tempdir-confinement", _self_test_workdir),
        ("sigterm-cleanup", _self_test_sigterm),
        ("target-entry-point-refuses-blind-reports", _self_test_target_entry),
        ("main-hardens-umask-for-children", _self_test_main_umask),
    )
    for name, fn in checks:
        fn()
        log(f"self-test {name}: OK")
    print(f"{GATE}: self-test OK ({len(checks)} checks, optimize={sys.flags.optimize})", flush=True)
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="test_dogfood_controllers_shadow.py")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--self-test-sigterm-child", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--bin-dir", type=Path)
    mode.add_argument("--target-kubeconfig", type=Path)
    ap.add_argument("--rustkube", type=Path, help="rustkube binary for --target-kubeconfig")
    ap.add_argument("--settle", default="5s")
    ap.add_argument("--measure", "--duration", dest="measure", default="8s", help="measured window, e.g. 8s or 168h (7 days)")
    ap.add_argument("--min-window", default=None, help="--target-kubeconfig: minimum measured window the report must prove (default: --measure)")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return EXIT_USAGE if e.code else 0
    harden_umask()
    if args.self_test_sigterm_child:
        return _sigterm_child()
    try:
        for v in (args.settle, args.measure, *([args.min_window] if args.min_window else [])):
            parse_duration(v)
    except GateFailure as e:
        log(str(e))
        return EXIT_USAGE
    install_signal_handlers()
    t0 = time.monotonic()
    try:
        _self_test_rbac()
        _self_test_reports()
        if args.self_test:
            return self_test()
        work = PrivateWorkdir()
        if args.bin_dir is not None:
            passed = live(args.bin_dir.resolve(), work, args.settle, args.measure)
        else:
            rk = args.rustkube or shutil.which("rustkube")
            if rk is None:
                log("--target-kubeconfig needs --rustkube PATH (or rustkube on PATH)")
                return EXIT_USAGE
            passed = target(Path(rk).resolve(), work, args.target_kubeconfig.resolve(), args.settle, args.measure, args.min_window)
        loose = work.audit_permissions()
        expect(not loose, f"private workdir hygiene: {loose}")
        for p in passed:
            log(f"PASS {p}")
        print(f"{GATE}: PASS ({len(passed)} checks, {time.monotonic() - t0:.1f}s)", flush=True)
        return 0
    except Interrupted as e:
        log(f"interrupted by {signal.Signals(e.signum).name}; cleaning up")
        return 128 + e.signum
    except GateFailure as e:
        print(f"{GATE}: FAIL: {e}", file=sys.stderr, flush=True)
        return 1
    finally:
        for err in run_cleanups():
            log(err)


if __name__ == "__main__":
    sys.exit(main())
