"""Step model and executor.

A capability group is a list of `Step`s. Each step runs one client command
(kubectl / helm / kustomize), an HTTP request with the kubeconfig's
credentials, a background process operation, or a Python action. Its result is
checked (`checks`) and recorded, normalised, in the group transcript so two
runs can be diffed.

Placeholders ``${name}`` in args, stdin, env, HTTP paths and headers are
expanded from the context variables (``ns``, ``work``, ``kver``, ``crdgroup``
and anything a previous step captured).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .normalize import Normalizer, parse_json_stream
from .util import (
    defer_signals,
    kill_process_group,
    register_child,
    run_in_group,
    strip_klog,
    transport_evidence,
    unregister_child,
)

PROFILES: dict[str, frozenset[str]] = {
    # kube-apiserver (or rk-apiserver) alone: no controllers, no nodes.
    "apiserver": frozenset({"api"}),
    # API server + controller-manager (GC, namespace, SA, deployment...), no nodes.
    "control-plane": frozenset({"api", "controllers"}),
    # Everything incl. scheduler + kubelet + container runtime.
    "full-cluster": frozenset({"api", "controllers", "nodes"}),
}

_VAR = re.compile(r"\$\{(\w+)\}")
# Server-issued values that must never land raw in a recorded `cmd`.
CMD_RV = re.compile(r"((?:resourceVersion|resource-version)=)(\d{2,})")
CMD_CONTINUE = re.compile(r"(continue=)([A-Za-z0-9_%=.-]{8,})")
TRANSPORTS = ("websocket", "spdy")


@dataclass
class Res:
    rc: int | None
    out: str = ""
    err: str = ""
    data: Any = None  # parsed stdout (before normalisation)
    extra: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)  # raw HTTP response headers
    raw: bytes | None = None  # raw (decompressed) HTTP response body, for strict checks; never recorded


Check = Callable[[Res, "Ctx"], "tuple[bool, str]"]


@dataclass
class Step:
    id: str
    kind: str = "kubectl"  # kubectl | helm | kustomize | http | py | bg_start | bg_wait | bg_stop
    args: list = field(default_factory=list)
    stdin: Any = None  # str, JSON-able object, or callable(ctx) -> str
    stdin_from: str | None = None  # raw stdout of an earlier step
    env: dict = field(default_factory=dict)
    rc: int | None = 0  # expected exit code; None accepts any
    parse: str = "text"  # text | json | json-stream | none
    checks: list = field(default_factory=list)
    requires: frozenset = frozenset({"api"})
    compare: str = "full"  # full | stdout | rc | none
    timeout: float = 60
    capture: dict = field(default_factory=dict)  # var -> callable(Res) -> str
    retry: float = 0  # seconds to keep retrying until rc+checks pass
    rv: str = "opaque"  # opaque | rank
    drop: list = field(default_factory=list)  # JSON paths removed before normalisation
    filter: Callable[[Any], Any] | None = None  # transform parsed/text output before normalising
    min_minor: int | None = None
    max_minor: int | None = None
    fn: Callable[[Ctx], Res] | None = None  # py steps
    http: dict | None = None  # {method, path, headers, body, stream}
    until: Callable[[str], bool] | None = None  # bg_wait condition
    namespaced: bool = True
    kubeconfig: str | None = None  # name of a ctx var holding an alternate kubeconfig path
    note: str = ""
    # Expected streaming transport ("websocket" | "spdy"). kubectl / bg_start steps
    # get `-v=8`; the step that sees kubectl's stderr (the kubectl step itself,
    # bg_wait / bg_stop, or a py helper) asserts what was really negotiated, so a
    # silent WebSocket -> SPDY fallback fails instead of passing.
    transport: str | None = None


@dataclass
class Ctx:
    group: str
    tool: str  # kubectl | helm
    slot: str  # "1.37" or "3"
    version: str
    minor: int  # kubectl minor in use
    features: frozenset
    ns: str
    work: Path
    kubeconfig: Path
    bins: dict  # kubectl, helm, kustomize -> path
    norm: Normalizer
    client: Any  # kube.KubeClient
    images: dict
    vars: dict = field(default_factory=dict)
    raw: dict = field(default_factory=dict)  # step id -> raw stdout
    bg: dict = field(default_factory=dict)
    verbose: bool = False
    captured: set = field(default_factory=set)  # vars captured from server output

    def expand(self, v: Any, record: bool = False) -> Any:
        """Substitute ``${var}``. With ``record=True`` (transcripts), vars captured
        from server output (RVs, continue tokens, ETags, pod names...) become
        ``<var>`` instead of their raw value."""
        if isinstance(v, str):
            def sub(m):
                name = m.group(1)
                if record and name in self.captured:
                    return f"<{name}>"
                return str(self.vars.get(name, m.group(0)))
            return _VAR.sub(sub, v)
        if isinstance(v, list):
            return [self.expand(x, record) for x in v]
        if isinstance(v, dict):
            return {self.expand(k, record): self.expand(x, record) for k, x in v.items()}
        return v

    def record_str(self, s: str) -> str:
        """Normalise a command-line / URL string for the transcript."""
        s = self.norm.scalar(self.expand(s, record=True))
        s = CMD_RV.sub(lambda m: f"{m.group(1)}<rv>", s)
        return CMD_CONTINUE.sub(lambda m: f"{m.group(1)}<continue>", s)

    def env(self, extra: dict | None = None) -> dict:
        home = self.work / "home"
        home.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": f"{Path(self.bins['kubectl']).parent}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TMPDIR": str(self.work / "tmp"),
            "HELM_CACHE_HOME": str(home / ".helm-cache"),
            "HELM_CONFIG_HOME": str(home / ".helm-config"),
            "HELM_DATA_HOME": str(home / ".helm-data"),
            "KUBECONFIG": str(self.kubeconfig),
            "SKEW_KUBECTL": str(self.bins["kubectl"]),
            "SKEW_NS": self.ns,
        }
        (self.work / "tmp").mkdir(parents=True, exist_ok=True)
        for k, v in (extra or {}).items():
            env[k] = self.expand(v)
        return env

    def kubectl(self, *args: str, kubeconfig: Path | None = None, namespaced: bool = True, verbose: bool = False) -> list[str]:
        cmd = [str(self.bins["kubectl"]), f"--kubeconfig={kubeconfig or self.kubeconfig}"]
        if namespaced:
            cmd.append(f"--namespace={self.ns}")
        if verbose:
            cmd.append("-v=8")
        return cmd + list(args)

    def run_kubectl(self, *args: str, stdin: str | None = None, timeout: float = 60, check: bool = False) -> Res:
        p = subprocess.run(self.kubectl(*args), input=stdin, capture_output=True, text=True, timeout=timeout, env=self.env(), cwd=self.work)
        if check and p.returncode != 0:
            raise RuntimeError(f"kubectl {' '.join(args)} failed: {p.stderr.strip()}")
        return Res(p.returncode, p.stdout, p.stderr)


# ---- executors ------------------------------------------------------------

def _stdin_text(step: Step, ctx: Ctx) -> str | None:
    if step.stdin_from:
        return ctx.raw.get(step.stdin_from, "")
    s = step.stdin
    if s is None:
        return None
    if callable(s):
        return s(ctx)
    if isinstance(s, (dict, list)):
        return json.dumps(ctx.expand(s))
    return ctx.expand(s)


def _command(step: Step, ctx: Ctx) -> list[str]:
    args = [str(a) for a in ctx.expand(list(step.args))]
    kc = Path(ctx.vars[step.kubeconfig]) if step.kubeconfig else ctx.kubeconfig
    if step.kind in ("kubectl", "bg_start") and (not args or args[0] not in ("@helm", "@kustomize")):
        return ctx.kubectl(*args, kubeconfig=kc, namespaced=step.namespaced, verbose=bool(step.transport))
    tool = step.kind if step.kind in ("helm", "kustomize") else args.pop(0)[1:]
    cmd = [str(ctx.bins[tool])]
    if tool == "helm":
        cmd += [f"--kubeconfig={kc}"] + ([f"--namespace={ctx.ns}"] if step.namespaced else [])
    return cmd + args


def _exec_proc(step: Step, ctx: Ctx) -> Res:
    cmd = _command(step, ctx)
    # Own process group: a timeout or an interrupt kills the whole group, never just the leader.
    rc, out, err = run_in_group(cmd, _stdin_text(step, ctx), step.timeout, ctx.env(step.env), ctx.work)
    if rc is None:
        return Res(None, out, err + f"\n<harness: timed out after {step.timeout}s>")
    return Res(rc, out, err)


def _exec_http(step: Step, ctx: Ctx) -> Res:
    h = ctx.expand(dict(step.http or {}))
    body = h.get("body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    kc = ctx.client if not step.kubeconfig else ctx.client.with_kubeconfig(Path(ctx.vars[step.kubeconfig]))
    return kc.request(h.get("method", "GET"), h["path"], headers=h.get("headers") or {}, body=body, timeout=step.timeout)


def _tail(path: Path, limit: int = 1 << 20) -> str:
    """Whole file, or its last 64 KiB once it exceeds `limit` (multi-MB log follows)."""
    size = path.stat().st_size
    if size <= limit:
        return path.read_text()
    with open(path, "rb") as f:
        f.seek(size - 65536)
        return f.read().decode("utf-8", "replace")


def _exec_bg(step: Step, ctx: Ctx) -> Res:
    name = step.args[0] if step.kind != "bg_start" else step.id
    if step.kind == "bg_start":
        out_f = ctx.work / f"bg-{step.id}.out"
        err_f = ctx.work / f"bg-{step.id}.err"
        stdin = _stdin_text(step, ctx)
        with open(out_f, "w") as so, open(err_f, "w") as se:
            with defer_signals():
                p = subprocess.Popen(_command(step, ctx), stdout=so, stderr=se,
                                     stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                                     text=True, env=ctx.env(step.env), cwd=ctx.work, start_new_session=True)
                register_child(p, pgid=p.pid)  # new session: pgid == pid, recorded before the leader can exit
        if stdin is not None:
            assert p.stdin is not None
            p.stdin.write(stdin)
            p.stdin.close()
        ctx.bg[step.id] = (p, out_f, err_f)
        return Res(0)
    p, out_f, err_f = ctx.bg[name]
    if step.kind == "bg_wait":
        deadline = time.monotonic() + step.timeout
        while True:
            text = _tail(out_f)
            if step.until is None or step.until(text):
                return Res(0, text, err_f.read_text())
            if p.poll() is not None or time.monotonic() > deadline:
                text = _tail(out_f)
                ok = step.until(text) if step.until else True
                return Res(0 if ok else 1, text, err_f.read_text() + ("" if ok else "\n<harness: condition not met>"))
            time.sleep(0.2)
    # bg_stop
    if p.poll() is None:
        kill_process_group(p, signal.SIGINT)
        try:
            p.wait(timeout=step.timeout or 10)
        except subprocess.TimeoutExpired:
            kill_process_group(p, signal.SIGKILL)
            p.wait()
    kill_process_group(p, signal.SIGKILL)  # the group, even when its leader exited on its own
    unregister_child(p)
    ctx.bg.pop(name, None)
    return Res(p.returncode, out_f.read_text(), err_f.read_text())


def execute(step: Step, ctx: Ctx) -> Res:
    if step.kind in ("kubectl", "helm", "kustomize"):
        return _exec_proc(step, ctx)
    if step.kind == "http":
        return _exec_http(step, ctx)
    if step.kind in ("bg_start", "bg_wait", "bg_stop"):
        return _exec_bg(step, ctx)
    if step.kind == "py":
        assert step.fn is not None
        return step.fn(ctx)
    raise ValueError(f"unknown step kind {step.kind}")


def _parse(step: Step, res: Res) -> str | None:
    """Parse stdout for json / json-stream steps. Returns an error description
    when stdout is non-empty but does not parse (a failing check, never a crash)."""
    if res.data is not None or step.kind == "http":
        return None
    if step.parse not in ("json", "json-stream") or not res.out.strip():
        return None
    try:
        res.data = json.loads(res.out) if step.parse == "json" else parse_json_stream(res.out)
    except ValueError as e:
        res.data = None
        return f"{type(e).__name__}: {e}"
    return None


def _normalise(step: Step, res: Res, ctx: Ctx) -> tuple[Any, str]:
    out: Any
    data = res.data
    if step.filter is not None:
        data = step.filter(data if data is not None else res.out)
    if step.parse == "none":
        out = None
    elif data is not None and not isinstance(data, str):
        if step.parse == "json-stream" and isinstance(data, list):
            out = ctx.norm.docs(data, rv_mode=step.rv, drop=step.drop)
        else:
            out = ctx.norm.json(data, rv_mode=step.rv, drop=step.drop)
    else:
        out = ctx.norm.text(data if isinstance(data, str) else res.out)
    return out, ctx.norm.text(res.err, tables=False)


def _record_cmd(step: Step, ctx: Ctx) -> list[str] | None:
    if step.kind in ("kubectl", "helm", "kustomize", "bg_start"):
        cmd = [ctx.record_str(str(a)) for a in step.args]
        if step.transport and step.kind in ("kubectl", "bg_start"):
            cmd = ["-v=8"] + cmd
        return cmd
    if step.kind == "http":
        h = step.http or {}
        return [h.get("method", "GET"), ctx.record_str(h["path"])] + [
            f"{k}: {'<etag>' if k.lower() == 'if-none-match' else ctx.record_str(str(v))}" for k, v in sorted((h.get("headers") or {}).items())]
    return None


def _attempt(step: Step, ctx: Ctx) -> tuple[Res, list[dict], dict | None]:
    """Execute once and evaluate rc + checks. Any harness-side exception (a
    command that cannot start, a py helper that raises...) becomes a failed
    step with diagnostics; KeyboardInterrupt / interrupts still propagate."""
    checks: list[dict] = []
    try:
        res = execute(step, ctx)
    except Exception as e:  # noqa: BLE001 - recorded as a failing step
        res = Res(None, "", f"<harness: step raised {type(e).__name__}: {e}>\n{traceback.format_exc(limit=6)}")
        checks.append({"check": "step executed", "ok": False, "detail": f"{type(e).__name__}: {e}"})
    evidence = None
    if step.transport and step.kind != "bg_start":
        evidence = transport_evidence(res.err)
        res.err = strip_klog(res.err)
        ok = evidence["negotiated"] == step.transport and not evidence["fallback"]
        checks.append({"check": f"negotiated {step.transport} (no fallback)", "ok": ok,
                       **({} if ok else {"detail": f"got {evidence['negotiated']} attempts={evidence['attempts']}"})})
    perr = _parse(step, res)
    if perr:
        checks.append({"check": f"stdout parses as {step.parse}", "ok": False, "detail": perr})
    if step.rc is not None and res.rc != step.rc:
        checks.append({"check": f"exit code == {step.rc}", "ok": False, "detail": f"got {res.rc}"})
    for chk in step.checks:
        try:
            ok, desc = chk(res, ctx)
        except Exception as e:  # a broken check is a failing check, never a crash
            ok, desc = False, f"{getattr(chk, 'desc', 'check')}: raised {type(e).__name__}: {e}"
        checks.append({"check": desc, "ok": bool(ok)})
    return res, checks, evidence


def run_step(step: Step, ctx: Ctx) -> dict:
    rec: dict[str, Any] = {"id": step.id, "kind": step.kind, "compare": step.compare}
    try:
        cmd = _record_cmd(step, ctx)
    except Exception as e:  # noqa: BLE001
        cmd = [f"<harness: cannot render cmd: {type(e).__name__}: {e}>"]
    if cmd is not None:
        rec["cmd"] = cmd
    if step.note:
        rec["note"] = step.note
    missing = sorted(step.requires - ctx.features)
    if missing:
        rec.update(status="skip", reason=f"profile lacks: {', '.join(missing)}")
        return rec
    if (step.min_minor and ctx.minor < step.min_minor) or (step.max_minor and ctx.minor > step.max_minor):
        rec.update(status="skip", reason=f"not applicable to client minor {ctx.minor}")
        return rec
    t0 = time.monotonic()
    deadline = t0 + step.retry
    attempts = 0
    while True:
        attempts += 1
        res, checks, evidence = _attempt(step, ctx)
        passed = all(c["ok"] for c in checks)
        if passed or time.monotonic() >= deadline:
            break
        time.sleep(min(1.0, max(0.2, step.retry / 20)))
    ctx.raw[step.id] = res.out
    for var, fn in step.capture.items():
        try:
            ctx.vars[var] = fn(res)
            ctx.captured.add(var)
        except Exception as e:
            checks.append({"check": f"capture {var}", "ok": False, "detail": f"{type(e).__name__}: {e}"})
            passed = False
    try:
        stdout, stderr = _normalise(step, res, ctx)
    except Exception as e:  # noqa: BLE001 - a broken filter / normaliser is a failing step, never a crash
        checks.append({"check": "filter/normalise output", "ok": False, "detail": f"{type(e).__name__}: {e}"})
        passed = False
        try:
            stdout, stderr = ctx.norm.text(res.out), ctx.norm.text(res.err, tables=False)
        except Exception:  # noqa: BLE001
            stdout, stderr = "<harness: output could not be normalised>", "<harness: output could not be normalised>"
    # Output a diff never looks at is not recorded (kept on failure for diagnosis):
    # it would only bloat goldens with timing-dependent or host-specific text.
    keep_out = not passed or step.compare in ("full", "stdout")
    keep_err = not passed or step.compare == "full"
    rec.update(
        status="pass" if passed else "fail",
        rc=res.rc,
        stdout=stdout if keep_out else None,
        stderr=stderr if keep_err else None,
        checks=[dict(c) for c in checks],
    )
    if evidence is not None:
        rec["transport"] = evidence
    if res.extra:
        rec["extra"] = res.extra
    if ctx.verbose:
        rec["_duration_ms"] = int((time.monotonic() - t0) * 1000)
        rec["_attempts"] = attempts
    return rec


def cleanup_bg(ctx: Ctx) -> None:
    for p, _, _ in list(ctx.bg.values()):
        # Signal the recorded process group regardless of p.poll(): workers forked
        # by a leader that already exited must not survive the step.
        kill_process_group(p, signal.SIGKILL)
        p.wait()
        unregister_child(p)
    ctx.bg.clear()


def which(name: str) -> str | None:
    return shutil.which(name)
