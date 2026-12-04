from __future__ import annotations

from ..dsl import (
    NODES,
    ctr,
    err_has,
    has,
    k,
    lacks,
    lines_eq,
    pending_pod,
    pod,
    py,
    wait_ready,
)
from ..podio import attach_roundtrip, make_file, pty_exec, sha256_of

# kubectl >= 1.30 uses WebSocket (v5.channel.k8s.io) by default and silently falls
# back to SPDY when the upgrade fails; this env forces SPDY. Every streaming step
# runs with -v=8 and asserts the transport that was really negotiated
# (Step.transport), so a broken WebSocket server cannot pass via the fallback.
SPDY = {"KUBECTL_REMOTE_COMMAND_WEBSOCKETS": "false"}
# kubectl 1.38 no longer honours the opt-out (it always offers WebSocket only), so
# forced-SPDY steps run with kubectl <= 1.37; the server's SPDY path stays covered.
SPDY_MAX_MINOR = 37
TRANSPORTS = [("ws", "websocket", {}), ("spdy", "spdy", SPDY)]
BIG = 100 * 1024 * 1024


def _pty(args, env, **kw):
    return lambda ctx: pty_exec(ctx, args, env=env, verbose=True, **kw)


def _attach(env):
    return lambda ctx: attach_roundtrip(ctx, ["attach", "-i", "ep-attach"], "hello\n", "got:hello", env=env, verbose=True)


def _transport_steps(t: str, transport: str, env: dict) -> list:
    tr = {"env": env, "transport": transport, "requires": NODES, "max_minor": SPDY_MAX_MINOR if transport == "spdy" else None}
    return [
        k(f"exec-rc-{t}", "exec", "ep1", "--", "sh", "-c", "echo out; echo err >&2; exit 3", rc=3, checks=[lines_eq("out"), err_has("err")], **tr),
        k(f"exec-stdin-half-close-{t}", "exec", "-i", "ep1", "--", "sh", "-c", "cat; echo EOF-SEEN", stdin="abc\ndef\n",
          checks=[lines_eq("abc", "def", "EOF-SEEN")], **tr),
        k(f"exec-container-{t}", "exec", "ep1", "-c", "side", "--", "sh", "-c", "echo from-side", checks=[lines_eq("from-side")], **tr),
        k(f"exec-not-found-binary-{t}", "exec", "ep1", "--", "/no/such/binary", rc=None, compare="rc", **tr),
        py(f"exec-tty-{t}", _pty(["exec", "-it", "ep1", "-c", "main", "--", "sh", "-c", "sleep 1; stty size; exit 7"], env), rc=7,
           checks=[has("40 120")], **tr),
        py(f"exec-tty-resize-{t}", _pty(["exec", "-it", "ep1", "-c", "main", "--", "sh", "-c", "sleep 1; stty size; sleep 4; stty size"], env,
                                        resize_to=(50, 100), resize_after=2.5),
           checks=[has("40 120", "50 100")], **tr),
    ]


def steps():
    out = [
        k("mk-pending", "create", "-f", "-", stdin=pending_pod("ep-pending"), checks=[has("pod/ep-pending created")]),
        k("exec-pending", "exec", "ep-pending", "--", "true", rc=1, timeout=30),
        k("attach-pending", "attach", "ep-pending", "--pod-running-timeout=2s", rc=1, timeout=30),
        # The local source exists, so the failure is the server's (no node to exec tar on), not a missing file.
        py("cp-pending-source", make_file("small.txt", 64), compare="none"),
        k("cp-pending", "cp", "${work}/small.txt", "ep-pending:/tmp/x", rc=1, timeout=30,
          checks=[err_has("pod ep-pending does not have a host assigned"), lacks("doesn't exist in local filesystem", where="err")]),
        k("exec-not-found", "exec", "nope", "--", "true", rc=1, checks=[err_has('pods "nope" not found')]),
        k("mk-pod", "create", "-f", "-", requires=NODES, stdin=pod(
            "ep1", ctr("main", "sleep", "3600"), ctr("side", "sleep", "3600"))),
        k("mk-attach-pod", "create", "-f", "-", requires=NODES, stdin=pod(
            "ep-attach", ctr("c", "sh", "-c", "echo attached-ready; while read l; do echo got:$l; done", stdin=True, tty=False))),
        wait_ready("ep1-ready", "pod/ep1"),
        wait_ready("ep-attach-ready", "pod/ep-attach"),
    ]
    for t, transport, env in TRANSPORTS:
        out += _transport_steps(t, transport, env)
    out += [
        *[py(f"attach-{t}", _attach(env), requires=NODES, transport=transport, checks=[has("got:hello")],
             max_minor=SPDY_MAX_MINOR if transport == "spdy" else None) for t, transport, env in TRANSPORTS],
        # kubectl cp (tar over exec): 100 MiB round trip must be byte-identical.
        py("cp-make-file", make_file("big.bin", BIG), requires=NODES, compare="none"),
        k("cp-upload", "cp", "${work}/big.bin", "ep1:/tmp/big.bin", "-c", "main", requires=NODES, timeout=300),
        k("cp-remote-sha", "exec", "ep1", "-c", "main", "--", "sha256sum", "/tmp/big.bin", requires=NODES, timeout=60,
          compare="rc", checks=[has("${sha_big_bin}")]),
        k("cp-download", "cp", "ep1:/tmp/big.bin", "${work}/big-back.bin", "-c", "main", requires=NODES, timeout=300),
        py("cp-download-sha", sha256_of("big-back.bin"), requires=NODES, compare="rc", checks=[has("${sha_big_bin}")]),
    ]
    return out
