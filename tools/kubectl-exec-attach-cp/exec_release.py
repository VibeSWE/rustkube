#!/usr/bin/env python3
"""Release stage of the Phase-1 gate `test-kubectl-exec-attach-cp`: real
unmodified pinned `kubectl` v1.36 / v1.37 / v1.38 `exec`, `attach` and `cp`
against the SHIPPED release `rustkube-server-single` (see
`tools/kubectl-logs/rk_release.py` for the server, modes, teardown and verdict
rules), through `kubectl -> apiserver pods/{exec,attach} -> kubelet
/exec|/attach -> runtime`.

Every requirement runs once per pinned kubectl AND per stream transport:

  websocket  kubectl's default (`v5.channel.k8s.io`); kubectl -v=8 must show
             the WebSocket upgrade and NO SPDY request (a silent client-go
             fallback to SPDY fails the gate)
  spdy       `KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false` (SPDY/3.1); for a kubectl
             without that opt-out (v1.38, `rk_release.SPDY_OPT_OUT_REMOVED`) the
             SPDY leg is FORCED through the create-only RBAC fallback: every
             streaming command runs `--as=rk-spdy-fallback` (only `create` on
             pods/exec + pods/attach), so the WebSocket GET is rejected 403 and
             kubectl falls back to SPDY POST; -v=8 must show exactly that

EVERY kubectl connection a requirement opens (each exec, the attach, both TTY
runs, the stdin half-close, BOTH `kubectl cp` directions and the in-container
sha256sum) runs with `-v=8` and is judged on its OWN stderr: one echo probe
never certifies another connection that may have fallen back. Within one
kubectl, EVERY streaming request is judged on its own as well
(`rk_release.stream_requests`): `kubectl cp` into the container opens a
`test -d` exec and a `tar` exec, and both must show the expected transport
(on the forced-fallback row: offer, 403, fallback, SPDY -- each of them).

  exec-transport         the transport above, `echo` round trip
  exec-exit-code         `sh -c 'echo out; echo err >&2; exit 7'`: rc exactly 7,
                         stdout/stderr separated, upstream `command terminated
                         with exit code 7`; `false` -> rc 1
  exec-default-container upstream `Defaulted container "app" out of: app, side`
  exec-stdin-half-close  `exec -i -- sh -c 'cat; echo after-eof'` with 256 KiB of
                         stdin: closing stdin reaches the process (cat ends) while
                         stdout stays open (`after-eof` arrives), rc 0
  exec-tty               real PTY (31x97): `exec -it -- stty size` == `31 97`;
                         `exec -it -- sh -c 'exit 5'` -> rc exactly 5
  exec-tty-resize        (real only) interactive `exec -it -- sh`: TIOCSWINSZ on
                         the PTY mid-session (45x140) reaches the container's
                         `stty size`; `exit 5` -> rc exactly 5
  attach-stdin           `attach -i` + stdin half-close (stdinOnce): real: the
                         container reads every line and sees EOF; fake: echo
  attach-output          `attach` without stdin: kubectl -v=8 shows the live
                         `101 Switching Protocols` upgrade of pods/<p>/attach and
                         never `falling back to logs`; real: a fresh marker
                         (random nonce, requested via exec AFTER the attach is
                         established) arrives on the attach stream while kubectl
                         and the container are still live
  cp-100mib              (real only) `kubectl cp` of a 100 MiB random file into
                         the container and back: SHA-256 identical in the
                         container (`sha256sum`, which must exit 0) and after
                         the round trip; every command must exit 0
  exec-missing-pod       clean failure, `pods "nope" not found`

plus, once per transport, a raw upgrade probe straight at the API server
(independent of kubectl): WebSocket v5 exec (`ws-probe` on channel 1, Success /
NonZeroExitCode 3 Status on channel 3) and the SPDY/3.1 handshake
(`X-Stream-Protocol-Version: v4.channel.k8s.io`).

kubectl v1.38 (see `rk_release.SPDY_OPT_OUT_REMOVED`) no longer honors the
SPDY opt-out env var: its SPDY leg runs EVERY requirement above with real
payloads through the forced create-only RBAC fallback (never N/A), and
`spdy-opt-out-removed` re-verifies on every run that it really still offers
WebSocket first, so a stale table entry fails the gate.

In `--fake-runtime` the runtime simulates exec / attach (built-in `echo`,
`cat`, `exit`, `stty size`, ...); `kubectl cp` (needs `tar`) and mid-session
resize are NOT-VERIFIED there, so the verdict is at best PREFLIGHT-PASS.

Usage:
  tools/kubectl-exec-attach-cp/exec_release.py --bin-dir target/release [--fake-runtime]
  tools/kubectl-exec-attach-cp/exec_release.py --node-local --bin-dir <dir>   (root)
  tools/kubectl-exec-attach-cp/exec_release.py --self-test
"""

from __future__ import annotations

import base64
import os
import pathlib
import re
import secrets
import signal
import sys
import urllib.parse
from typing import Any, Callable, Sequence

HERE = pathlib.Path(__file__).resolve().parent
LIB = HERE.parent / "kubectl-logs"
for p in (HERE, LIB):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import rk_release as rk  # noqa: E402

GATE = "test-kubectl-exec-attach-cp"
NS = "rk-exec"
CP_BYTES = 100 * 1024 * 1024
STDIN_BYTES = 256 * 1024
TTY_SIZE = (31, 97)
TTY_RESIZE = (45, 140)
# How long one interactive PTY step may wait for the container's answer.
PTY_EXPECT_S = 20.0
# How long `attach` may take to show its upgrade response in -v=8 after output arrived.
ATTACH_UPGRADE_WAIT_S = 30.0
DEFAULT_NOTICE = 'Defaulted container "app" out of: app, side'
SPDY_EXEC_PROTOCOLS = ("v4.channel.k8s.io", "v3.channel.k8s.io", "v2.channel.k8s.io", "channel.k8s.io")
V8 = "-v=8"
# Every per-transport row: (requirement, real_only).
REQUIREMENTS: tuple[tuple[str, bool], ...] = (
    ("exec-transport", False),
    ("exec-exit-code", False),
    ("exec-default-container", False),
    ("exec-stdin-half-close", False),
    ("exec-tty", False),
    ("exec-tty-resize", True),
    ("attach-stdin", False),
    ("attach-output", False),
    ("cp-100mib", True),
    ("exec-missing-pod", False),
)
# The create-only RBAC that forces kubectl v1.38's SPDY fallback (`rk.ensure_spdy_fallback_rbac`).
FALLBACK_SUBRESOURCES = ("pods/exec", "pods/attach")
FALLBACK_READ_RULES = ({"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch"]},)
REAL_ONLY_WHY = {
    "exec-tty-resize": "needs an interactive shell in a real container",
    "cp-100mib": "kubectl cp needs `tar` in a real container",
}
ONCE_ROWS = ("upgrade-probe-websocket-v5", "upgrade-probe-spdy")
TICKER_SCRIPT = (
    "i=0; while true; do if [ -e /tmp/mark ]; then echo \"mark-$(cat /tmp/mark)\"; rm -f /tmp/mark; fi; "
    "echo tick-$i; i=$((i+1)); sleep 1; done"
)


# ---------------------------------------------------------------------------
# Pure judges (unit-tested, mutation-tested)
# ---------------------------------------------------------------------------


def judge_exit(r_rc: int, stdout: str, stderr: str, want_rc: int, want_out: str, want_err: str) -> list[str]:
    errs = []
    if r_rc != want_rc:
        errs.append(f"exit code {r_rc}, want exactly {want_rc}")
    if stdout != want_out:
        errs.append(f"stdout {stdout[:200]!r}, want {want_out!r}")
    clean = rk.strip_klog(stderr)
    if want_err and want_err not in clean:
        errs.append(f"stderr lacks {want_err!r}: {clean[-300:]!r}")
    if want_rc and f"command terminated with exit code {want_rc}" not in clean:
        errs.append(f"stderr lacks upstream 'command terminated with exit code {want_rc}': {clean[-300:]!r}")
    if want_out and want_out in clean:
        errs.append("stdout content leaked into stderr")
    return errs


def judge_half_close(rc: int, out: bytes, sent: bytes) -> list[str]:
    errs = []
    if rc != 0:
        errs.append(f"rc {rc}, want 0")
    want = sent + b"after-eof\n"
    if out != want:
        if out.startswith(sent):
            errs.append(f"stdin echoed but `after-eof` missing/wrong: tail {out[len(sent):][:80]!r}")
        else:
            errs.append(f"stdin echo differs: got {len(out)} bytes, want {len(want)} (first diff at {_first_diff(out, want)})")
    return errs


def _first_diff(a: bytes, b: bytes) -> int:
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def judge_tty_size(rc: int, out: str, size: tuple[int, int]) -> list[str]:
    errs = [] if rc == 0 else [f"rc {rc}, want 0"]
    if not re.search(rf"(^|\n){size[0]} {size[1]}\n", out):
        errs.append(f"PTY size {size[0]} {size[1]} not reported: {out[-200:]!r}")
    return errs


def judge_tty_resize(rc: int, out: str, before: tuple[int, int], after: tuple[int, int], want_rc: int) -> list[str]:
    errs = [] if rc == want_rc else [f"rc {rc}, want exactly {want_rc}"]
    a = out.find(f"{before[0]} {before[1]}\n")
    b = out.find(f"{after[0]} {after[1]}\n")
    if a < 0:
        errs.append(f"initial size {before} not seen: {out[-300:]!r}")
    if b < 0 or b < a:
        errs.append(f"resized size {after} not seen after the initial one: {out[-300:]!r}")
    return errs


def judge_attach_stdin(mode: str, rc: int, out: str, sent_lines: list[str]) -> list[str]:
    errs = [] if rc == 0 else [f"rc {rc}, want 0"]
    if mode == rk.MODE_REAL:
        got = out.splitlines()
        if got[:1] == ["attach-ready"]:
            got = got[1:]
        want = [f"got:{line}" for line in sent_lines] + ["stdin-eof"]
        if got != want:
            errs.append(f"attach: got {got!r}, want {want!r}")
    else:
        want_s = "".join(f"{line}\n" for line in sent_lines)
        if out != want_s:
            errs.append(f"attach echo: got {out!r}, want {want_s!r}")
    return errs


def attach_output_seen(mode: str, text: str) -> bool:
    if mode == rk.MODE_REAL:
        return re.search(r"(^|\n)tick-\d+\n", text) is not None
    return f"rustkube fake runtime: attached to container app of pod {NS}/ticker\n" in text


def judge_attach_output(mode: str, t: str, stdout: str, stderr: str, nonce: str | None, alive_after: bool, via_fallback: bool = False) -> list[str]:
    """Output-only attach is LIVE, not replayed logs: this connection's own
    `-v=8` shows the attach upgrade on transport `t` (101, no fallback to
    logs); real mode: the fresh marker for `nonce` (requested after the
    attach was established) arrived, and kubectl was still attached after it."""
    errs = rk.upgrade_errors(stderr, "attach") + rk.connection_errors("attach", t, "remotecommand", stderr, via_fallback=via_fallback)
    if not attach_output_seen(mode, stdout):
        errs.append(f"attach: no container output: {stdout[-200:]!r}")
    if mode == rk.MODE_REAL:
        if not nonce or not re.search(rf"(^|\n)mark-{re.escape(nonce)}\n", stdout):
            errs.append(f"attach: fresh marker mark-{nonce} (emitted after attaching) never arrived: {stdout[-200:]!r}")
    if not alive_after:
        errs.append("attach: kubectl was no longer attached after the output arrived (exited / replay)")
    return errs


def parse_sha256sum(out: str) -> str | None:
    m = re.match(r"^([0-9a-f]{64})\s", out)
    return m.group(1) if m else None


def judge_cp(src: tuple[int, str], up_rc: int, remote_sha_rc: int, remote_sha_out: str, down_rc: int, down: tuple[int, str] | None) -> list[str]:
    """Every command must exit 0 BEFORE its output counts: a matching digest
    printed by a `sha256sum` exec that then timed out (124) or failed is no evidence."""
    size, sha = src
    errs = []
    if up_rc != 0:
        errs.append(f"kubectl cp into the container: rc {up_rc}")
    if remote_sha_rc != 0:
        errs.append(f"sha256sum in the container: rc {remote_sha_rc}, want 0 (its output is not accepted)")
    else:
        remote = parse_sha256sum(remote_sha_out)
        if remote != sha:
            errs.append(f"sha256 in the container {remote!r} != source {sha}")
    if down_rc != 0:
        errs.append(f"kubectl cp out of the container: rc {down_rc}")
    if down is None:
        errs.append("no file copied back")
    else:
        if down[0] != size:
            errs.append(f"copied back {down[0]} bytes, want {size} (truncated or padded)")
        if down[1] != sha:
            errs.append(f"sha256 after the round trip {down[1]} != source {sha}")
    return errs


def exec_path(pod: str, container: str, command: list[str], *, stdin: bool = False) -> str:
    q = [("command", c) for c in command] + [("container", container), ("stdout", "true"), ("stderr", "true")]
    if stdin:
        q.append(("stdin", "true"))
    return f"/api/v1/namespaces/{NS}/pods/{pod}/exec?{urllib.parse.urlencode(q)}"


# ---------------------------------------------------------------------------
# Suite
# ---------------------------------------------------------------------------


def pod(name: str, image: str, containers: list[dict[str, Any]], **spec: Any) -> dict[str, Any]:
    for c in containers:
        c.setdefault("image", image)
        c.setdefault("imagePullPolicy", "IfNotPresent")
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": {"gate": "kubectl-exec-attach-cp"}},
        "spec": {"terminationGracePeriodSeconds": 1, "containers": containers, **spec},
    }


def sh(script: str) -> list[str]:
    return ["sh", "-c", script]


class ExecSuite(rk.Suite):
    gate = GATE
    namespace = NS

    @classmethod
    def required_rows(cls, slots: Sequence[str]) -> rk.RequiredRows:
        rows: rk.RequiredRows = {"setup": rk.ROW_PASS, **{n: rk.ROW_PASS for n in ONCE_ROWS}}
        for slot in slots:
            rows.update(rk.transport_rows(slot, REQUIREMENTS))
        return rows

    def __init__(self, ctx: rk.Context) -> None:
        super().__init__(ctx)
        self.cp_src: tuple[int, str] | None = None

    def setup(self, k: rk.Kubectl) -> None:
        img = self.ctx.image
        rk.ensure_namespace(k, NS)
        k.apply(pod("shell", img, [
            {"name": "app", "command": sh("exec sleep 3600")},
            {"name": "side", "command": sh("exec sleep 3600")},
        ]))  # fmt: skip
        k.apply(pod("ticker", img, [{"name": "app", "command": sh(TICKER_SCRIPT)}]))
        rk.wait_pod_running(k, NS, "shell", ["app", "side"], timeout=180)
        rk.wait_pod_running(k, NS, "ticker", ["app"], timeout=180)
        rk.ensure_spdy_fallback_rbac(k, NS, FALLBACK_SUBRESOURCES, FALLBACK_READ_RULES)

    def run_slot(self, k: rk.Kubectl, g: rk.Gate) -> None:
        for transport in rk.TRANSPORTS:
            if transport == "spdy" and not rk.spdy_leg_available(k.slot):
                self.spdy_opt_out_removed(k, g)
            self.run_transport(k, g, transport)

    def spdy_opt_out_removed(self, k: rk.Kubectl, g: rk.Gate) -> None:
        def t_opt_out() -> str:
            r = k.run("exec", "-n", NS, V8, "shell", "-c", "app", "--", "echo", "transport-probe", transport="spdy")
            # The transcript is evidence only from a COMPLETE capture of an exec that
            # succeeded: an `rc=125` (cut-off capture) or a failed exec proves nothing.
            rk.expect(r.complete and (r.rc, r.stdout) == (0, "transport-probe\n"), f"SPDY opt-out probe: {r.brief()}")
            errs = rk.spdy_opt_out_errors(k.slot, "remotecommand", rk.transport_evidence(r.err))
            rk.expect(not errs, errs)
            return "KUBECTL_REMOTE_COMMAND_WEBSOCKETS=false is ignored: WebSocket offered first"

        g.check(f"[{k.slot}/spdy] spdy-opt-out-removed", t_opt_out)

    def run_transport(self, k: rk.Kubectl, g: rk.Gate, t: str) -> None:
        mode, s = self.ctx.mode, f"[{k.slot}/{t}]"
        fb = rk.spdy_via_fallback(k.slot, t)  # forced create-only RBAC fallback (kubectl v1.38 SPDY leg)

        def ex(*args: str, **kw: Any) -> rk.KResult:
            # Every exec carries its own -v=8 transport evidence.
            return k.run("exec", "-n", NS, V8, *args, transport=t, **kw)

        def conn(what: str, stderr: str) -> list[str]:
            return rk.connection_errors(what, t, "remotecommand", stderr, via_fallback=fb)

        def t_transport() -> str:
            r = ex("shell", "-c", "app", "--", "echo", "transport-probe")
            errs = [] if (r.rc, r.stdout) == (0, "transport-probe\n") else [r.brief()]
            errs += conn("exec echo", r.err)
            rk.expect(not errs, errs)
            return f"{t} negotiated, " + ("forced fallback after a rejected WebSocket upgrade" if fb else "no fallback")

        def t_exit() -> str:
            r = ex("shell", "-c", "app", "--", "sh", "-c", "echo out; echo err >&2; exit 7")
            errs = judge_exit(r.rc, r.stdout, r.err, 7, "out\n", "err\n") + conn("exec exit 7", r.err)
            r1 = ex("shell", "-c", "app", "--", "false")
            errs += [f"false: {e}" for e in judge_exit(r1.rc, r1.stdout, r1.err, 1, "", "")] + conn("exec false", r1.err)
            rk.expect(not errs, errs)
            return "rc 7 / rc 1, streams separated"

        def t_default() -> str:
            r = ex("shell", "--", "echo", "hi")
            errs = judge_exit(r.rc, r.stdout, r.err, 0, "hi\n", DEFAULT_NOTICE) + conn("exec default container", r.err)
            rk.expect(not errs, errs)
            return "notice + default container"

        def t_half_close() -> str:
            data = (base64.b64encode(os.urandom(STDIN_BYTES * 3 // 4)) + b"\n")[:STDIN_BYTES]
            data = data.rstrip(b"\n") + b"\n"
            r = ex("-i", "shell", "-c", "app", "--", "sh", "-c", "cat; echo after-eof", stdin=data, timeout=120)
            errs = judge_half_close(r.rc, r.out, data) + conn("exec -i half-close", r.err)
            rk.expect(not errs, errs + [rk.strip_klog(r.err)[-300:]])
            return f"{len(data)} bytes echoed, EOF propagated, stdout stayed open"

        def t_tty() -> str:
            env, argv = k.env(t), k.argv(["exec", "-n", NS, V8, "-it", "shell", "-c", "app", "--", "stty", "size"], t)
            rc, out, err = rk.run_pty(argv, env, k.home, TTY_SIZE, timeout=60)
            errs = judge_tty_size(rc, out, TTY_SIZE) + conn("exec -it stty size", err)
            argv = k.argv(["exec", "-n", NS, V8, "-it", "shell", "-c", "app", "--", "sh", "-c", "exit 5"], t)
            rc5, out5, err5 = rk.run_pty(argv, env, k.home, TTY_SIZE, timeout=60)
            if rc5 != 5:
                errs.append(f"-it exit 5: rc {rc5} ({out5[-200:]!r} {rk.strip_klog(err5)[-200:]!r})")
            errs += conn("exec -it exit 5", err5)
            rk.expect(not errs, errs + [rk.strip_klog(err)[-300:]])
            return f"{TTY_SIZE[0]}x{TTY_SIZE[1]}, rc 5"

        def t_tty_resize() -> str:
            argv = k.argv(["exec", "-n", NS, V8, "-it", "shell", "-c", "app", "--", "sh"], t)
            steps = [
                ("expect", r"# ", PTY_EXPECT_S + 10), ("send", b"stty size\n"), ("expect", rf"{TTY_SIZE[0]} {TTY_SIZE[1]}\n", PTY_EXPECT_S),
                ("resize", *TTY_RESIZE), ("send", b"stty size\n"), ("expect", rf"{TTY_RESIZE[0]} {TTY_RESIZE[1]}\n", PTY_EXPECT_S),
                ("send", b"exit 5\n"),
            ]  # fmt: skip
            rc, out, err = rk.run_pty(argv, k.env(t), k.home, TTY_SIZE, steps, timeout=90)
            errs = judge_tty_resize(rc, out, TTY_SIZE, TTY_RESIZE, 5) + conn("exec -it sh (resize)", err)
            rk.expect(not errs, errs)
            return f"{TTY_SIZE} -> {TTY_RESIZE} mid-session, rc 5"

        def t_attach_stdin() -> str:
            name = f"attach-{k.slot.replace('.', '')}-{t}"
            k.apply(pod(name, self.ctx.image, [{
                "name": "app", "stdin": True, "stdinOnce": True, "tty": False,
                "command": sh('echo attach-ready; while read line; do echo "got:$line"; done; echo stdin-eof'),
            }], restartPolicy="Never"))  # fmt: skip
            rk.wait_pod_running(k, NS, name, ["app"], timeout=180)
            lines = ["one", "two", "three"]
            r = k.run("attach", "-n", NS, V8, "-i", name, "-c", "app", stdin="".join(f"{x}\n" for x in lines).encode(), transport=t, timeout=60)
            errs = judge_attach_stdin(mode, r.rc, r.stdout, lines) + conn("attach -i", r.err)
            k.run("delete", "pod", "-n", NS, name, "--wait=false")
            rk.expect(not errs, errs + [rk.strip_klog(r.err)[-300:]])
            return "stdin delivered, EOF seen, rc 0"

        def t_attach_output() -> str:
            nonce: str | None = None
            marker_errs: list[str] = []
            b = k.bg("attach", "-n", NS, V8, "ticker", "-c", "app", transport=t)
            try:
                b.wait_for(lambda txt: attach_output_seen(mode, txt), "attach output", timeout=30)
                rk.wait_until("attach upgrade in kubectl -v=8", lambda: not rk.upgrade_errors(b.stderr(), "attach"), ATTACH_UPGRADE_WAIT_S,
                              on_timeout=lambda: repr(rk.strip_klog(b.stderr())[-300:]))  # fmt: skip
                if mode == rk.MODE_REAL:
                    # Requested only now, so it cannot be part of any replayed log.
                    nonce = secrets.token_hex(8)
                    r = ex("ticker", "-c", "app", "--", "sh", "-c", f"echo {nonce} > /tmp/mark")
                    rk.expect(r.rc == 0, f"marker exec: {r.brief()}")
                    # The marker exec is a streaming command of this row too: its own
                    # transcript must show the row's transport (R4 P1-3).
                    marker_errs = conn("attach marker exec", r.err)
                    b.wait_for(lambda txt: f"mark-{nonce}\n" in txt, "fresh marker on the attach stream", timeout=30)
                alive_after = b.alive()
            finally:
                b.stop(signal.SIGINT)
            errs = rk.bg_capture_errors(b, "attach") + marker_errs
            errs += judge_attach_output(mode, t, b.stdout(), b.stderr(), nonce, alive_after, via_fallback=fb)
            rk.expect(not errs, errs)
            return "live attach (101, no replay)" + (", fresh marker streamed" if nonce else "")

        def t_cp() -> str:
            if self.cp_src is None:
                src = self.ctx.run_dir / "cp-src.bin"
                sha = rk.write_random_file(src, CP_BYTES)
                self.cp_src = (CP_BYTES, sha)
            src = self.ctx.run_dir / "cp-src.bin"
            remote = f"/tmp/cp-{k.slot.replace('.', '')}-{t}.bin"
            down = self.ctx.run_dir / f"cp-down-{k.slot}-{t}.bin"
            try:
                up = k.run("cp", str(src), f"{NS}/shell:{remote}", "-c", "app", V8, transport=t, timeout=600)
                rsum = ex("shell", "-c", "app", "--", "sha256sum", remote, timeout=120)
                dn = k.run("cp", f"{NS}/shell:{remote}", str(down), "-c", "app", V8, transport=t, timeout=600)
                got = rk.sha256_file(down) if down.is_file() else None
            finally:
                ex("shell", "-c", "app", "--", "rm", "-f", remote, timeout=60)
                down.unlink(missing_ok=True)
            errs = judge_cp(self.cp_src, up.rc, rsum.rc, rsum.stdout, dn.rc, got)
            # Per streaming request: `cp` into the container is `test -d` + `tar` (R3 P1-2).
            errs += conn("cp into the container", up.err) + conn("sha256sum exec", rsum.err) + conn("cp out of the container", dn.err)
            rk.expect(not errs, errs + [up.brief(), dn.brief()])
            return f"100 MiB in + out, sha256 {self.cp_src[1][:16]}... identical"

        def t_missing() -> str:
            r = ex("nope", "--", "true")
            rk.expect(0 < r.rc < 124 and 'pods "nope" not found' in r.err, r.brief())
            return "404"

        fns: dict[str, Callable[[], str]] = {
            "exec-transport": t_transport, "exec-exit-code": t_exit, "exec-default-container": t_default,
            "exec-stdin-half-close": t_half_close, "exec-tty": t_tty, "exec-tty-resize": t_tty_resize,
            "attach-stdin": t_attach_stdin, "attach-output": t_attach_output, "cp-100mib": t_cp, "exec-missing-pod": t_missing,
        }  # fmt: skip
        for name, real_only in REQUIREMENTS:
            g.check(f"{s} {name}", fns[name], real_only=real_only, why=REAL_ONLY_WHY.get(name, ""))

    def run_once(self, g: rk.Gate) -> None:
        ep = self.ctx.endpoint

        def t_ws() -> str:
            rk.expect(ep is not None, "no API endpoint")
            errs = rk.probe_ws_exec(ep, exec_path("shell", "app", ["echo", "ws-probe"]), b"ws-probe\n", 0)
            errs += rk.probe_ws_exec(ep, exec_path("shell", "app", ["sh", "-c", "exit 3"]), b"", 3)
            rk.expect(not errs, errs)
            return "v5.channel.k8s.io: stdout channel + Success / NonZeroExitCode 3"

        def t_spdy() -> str:
            rk.expect(ep is not None, "no API endpoint")
            errs = rk.probe_spdy(ep, exec_path("shell", "app", ["echo", "spdy-probe"]), SPDY_EXEC_PROTOCOLS, "v4.channel.k8s.io")
            rk.expect(not errs, errs)
            return "SPDY/3.1 101, v4.channel.k8s.io"

        g.check(ONCE_ROWS[0], t_ws)
        g.check(ONCE_ROWS[1], t_spdy)


def main(argv: list[str] | None = None) -> int:
    return rk.main_for(
        GATE, ExecSuite, "Release stage of test-kubectl-exec-attach-cp (shipped rustkube-server-single)",
        "/tmp/rk-kubectl-exec-release", HERE / "test_exec_release_unit.py", argv,
    )  # fmt: skip


if __name__ == "__main__":
    sys.exit(main())
