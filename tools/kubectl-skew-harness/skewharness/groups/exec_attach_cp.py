from __future__ import annotations

from ..dsl import (NODES, ctr, err_has, has, k, lines_eq, pending_pod, pod, py, wait_ready)
from ..podio import attach_roundtrip, make_file, pty_exec, sha256_of

# kubectl >= 1.30 uses WebSocket (v5.channel.k8s.io) by default; this env forces SPDY.
SPDY = {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false"}
TRANSPORTS = [("ws", {}), ("spdy", SPDY)]
BIG = 100 * 1024 * 1024


def _pty(args, env, **kw):
    return lambda ctx: pty_exec(ctx, args, env=env, **kw)


def _attach(env):
    return lambda ctx: attach_roundtrip(ctx, ["attach", "-i", "ep-attach"], "hello\n", "got:hello", env=env)


def _transport_steps(t: str, env: dict) -> list:
    return [
        k(f"exec-rc-{t}", "exec", "ep1", "--", "sh", "-c", "echo out; echo err >&2; exit 3", env=env, rc=3, requires=NODES,
          checks=[lines_eq("out"), err_has("err")]),
        k(f"exec-stdin-half-close-{t}", "exec", "-i", "ep1", "--", "sh", "-c", "cat; echo EOF-SEEN", stdin="abc\ndef\n", env=env, requires=NODES,
          checks=[lines_eq("abc", "def", "EOF-SEEN")]),
        k(f"exec-container-{t}", "exec", "ep1", "-c", "side", "--", "sh", "-c", "echo from-side", env=env, requires=NODES, checks=[lines_eq("from-side")]),
        k(f"exec-not-found-binary-{t}", "exec", "ep1", "--", "/no/such/binary", env=env, rc=None, requires=NODES, compare="rc"),
        py(f"exec-tty-{t}", _pty(["exec", "-it", "ep1", "-c", "main", "--", "sh", "-c", "sleep 1; stty size; exit 7"], env), rc=7, requires=NODES,
           checks=[has("40 120")]),
        py(f"exec-tty-resize-{t}", _pty(["exec", "-it", "ep1", "-c", "main", "--", "sh", "-c", "sleep 1; stty size; sleep 4; stty size"], env, resize_to=(50, 100), resize_after=2.5),
           requires=NODES, checks=[has("40 120", "50 100")]),
    ]


def steps():
    out = [
        k("mk-pending", "create", "-f", "-", stdin=pending_pod("ep-pending"), checks=[has("pod/ep-pending created")]),
        k("exec-pending", "exec", "ep-pending", "--", "true", rc=1, timeout=30),
        k("attach-pending", "attach", "ep-pending", "--pod-running-timeout=2s", rc=1, timeout=30),
        k("cp-pending", "cp", "${work}/nothing", "ep-pending:/tmp/x", rc=1, timeout=30),
        k("exec-not-found", "exec", "nope", "--", "true", rc=1, checks=[err_has('pods "nope" not found')]),
        k("mk-pod", "create", "-f", "-", requires=NODES, stdin=pod(
            "ep1", ctr("main", "sleep", "3600"), ctr("side", "sleep", "3600"))),
        k("mk-attach-pod", "create", "-f", "-", requires=NODES, stdin=pod(
            "ep-attach", ctr("c", "sh", "-c", "echo attached-ready; while read l; do echo got:$l; done", stdin=True, tty=False))),
        wait_ready("ep1-ready", "pod/ep1"),
        wait_ready("ep-attach-ready", "pod/ep-attach"),
    ]
    for t, env in TRANSPORTS:
        out += _transport_steps(t, env)
    out += [
        *[py(f"attach-{t}", _attach(env), requires=NODES, checks=[has("got:hello")]) for t, env in TRANSPORTS],
        # kubectl cp (tar over exec): 100 MiB round trip must be byte-identical.
        py("cp-make-file", make_file("big.bin", BIG), requires=NODES, compare="none"),
        k("cp-upload", "cp", "${work}/big.bin", "ep1:/tmp/big.bin", "-c", "main", requires=NODES, timeout=300),
        k("cp-remote-sha", "exec", "ep1", "-c", "main", "--", "sha256sum", "/tmp/big.bin", requires=NODES, timeout=60,
          compare="rc", checks=[has("${sha_big_bin}")]),
        k("cp-download", "cp", "ep1:/tmp/big.bin", "${work}/big-back.bin", "-c", "main", requires=NODES, timeout=300),
        py("cp-download-sha", sha256_of("big-back.bin"), requires=NODES, compare="rc", checks=[has("${sha_big_bin}")]),
    ]
    return out
