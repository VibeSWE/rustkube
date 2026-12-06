#!/usr/bin/env python3
"""Release stage of the Phase-1 gate `test-kubectl-port-forward-proxy`: real
unmodified pinned `kubectl` v1.36 / v1.37 / v1.38 `port-forward` and `proxy`
plus the `pods/proxy`, `services/proxy` and `nodes/proxy` subresources against
the SHIPPED release `rustkube-server-single` (see
`tools/kubectl-logs/rk_release.py` for the server, modes, teardown and verdict
rules).

Every requirement runs once per pinned kubectl AND per stream transport
(`websocket`: kubectl's default `SPDY/3.1+portforward.k8s.io` WebSocket
tunnel, and kubectl -v=8 must show NO SPDY fallback; `spdy`:
`KUBECTL_PORT_FORWARD_WEBSOCKETS=false`, and for a kubectl without that opt-out
(v1.38, `rk_release.SPDY_OPT_OUT_REMOVED`) the FORCED create-only RBAC fallback:
`--as=rk-spdy-fallback` holds only `create` on pods/portforward, so the
WebSocket GET is rejected 403 and kubectl falls back to SPDY POST; -v=8 must
show exactly that):

  pf-pod                 `port-forward pod/web :8080 :8081`: both ports forwarded
                         (transport evidence from -v=8), 3 requests per port,
                         exact bodies
  pf-concurrent-streams  `CONCURRENT_STREAMS` streams through ONE `port-forward
                         pod/web :8080` must be in flight AT THE SAME TIME at the
                         responder: real: a bounded server-side rendezvous (the
                         busybox httpd CGI `/cgi-bin/rv` holds every response
                         until all N requests of the burst have arrived, else
                         `rendezvous-timeout`); fake: N echo streams held open
                         together through a two-phase barrier (every stream
                         echoes nonce 1 with none closed, then every STILL-OPEN
                         stream echoes nonce 2). A forwarder / responder that
                         serializes streams fails.
  pf-bulk                4 MiB through the forward, SHA-256 identical (real: GET
                         of /big.bin from busybox httpd; fake: raw TCP echo)
  pf-service             `port-forward svc/web :80`: like real kubectl, resolved to
                         the pod's targetPort (`Forwarding from 127.0.0.1:L -> 8080`)
  pf-deployment          `port-forward deployment/web-deploy :8080` reaches the
                         Deployment's pod (real: its own `/www-deploy` body; fake:
                         the fake runtime's body naming one of its pods)
  pf-missing-pod         clean failure, `pods "nope" not found`
  proxy-nodes            `nodes/<node>/proxy/healthz` == `ok` through `kubectl
                         proxy` AND `kubectl get --raw`; a missing pod's
                         `pods/nope:8080/proxy/` is a 404 (non-200 => failure)
  proxy-pods-services    (real only) `pods/web:{8080,8081}/proxy/` and
                         `services/web:{80,81}/proxy/` through `kubectl proxy`
                         and `kubectl get --raw` return the pod's bodies

Every port-forward (pod, concurrent, bulk, service, deployment) runs with
`-v=8` and is judged on its OWN stderr (one forward never certifies another
that may have fallen back).

Setup (real mode) waits for the Service's ready `EndpointSlice`s
(discovery.k8s.io/v1, `kubernetes.io/service-name=web`; each target port
advertised by a slice that itself has a ready address): the shipped controller
publishes EndpointSlices, which is what the service proxy dials (never legacy
`Endpoints`).

Once per kubectl `discovery` (`/api/v1` lists pods/portforward, pods/proxy,
services/proxy, nodes/proxy, pods/exec, pods/attach, pods/log) and, once per
transport, a raw upgrade probe straight at the API server: WebSocket
`SPDY/3.1+portforward.k8s.io` and SPDY/3.1 `portforward.k8s.io` handshakes.
kubectl v1.38 additionally has `spdy-opt-out-removed`, which re-verifies on
every run that it still offers WebSocket first (a stale table entry fails).

In `--fake-runtime` the runtime's stand-in pod ports answer HTTP with
`rustkube fake runtime: <ns>/<pod> port <port>` and echo any other byte
stream; there is no pod network, so pods/services proxy is NOT-VERIFIED and the
verdict is at best PREFLIGHT-PASS.

Usage:
  tools/kubectl-port-forward-proxy/pf_release.py --bin-dir target/release [--fake-runtime]
  tools/kubectl-port-forward-proxy/pf_release.py --node-local --bin-dir <dir>   (root)
  tools/kubectl-port-forward-proxy/pf_release.py --self-test
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import secrets
import signal
import socket
import sys
import threading
import time
from typing import Any, Callable, Sequence

HERE = pathlib.Path(__file__).resolve().parent
LIB = HERE.parent / "kubectl-logs"
for p in (HERE, LIB):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import rk_release as rk  # noqa: E402

GATE = "test-kubectl-port-forward-proxy"
NS = "rk-pf"
DEPLOY = "web-deploy"
BIG_BYTES = 4 * 1024 * 1024
FORWARD_RE = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+) -> (\d+)")
PROXY_RE = re.compile(r"Starting to serve on 127\.0\.0\.1:(\d+)")
DISCOVERY_SUBRESOURCES = ("pods/portforward", "pods/proxy", "services/proxy", "nodes/proxy", "pods/exec", "pods/attach", "pods/log")
SERVICE_PORTS = {80: 8080, 81: 8081}
#: Streams that must be simultaneously active at the responder (pf-concurrent-streams).
CONCURRENT_STREAMS = 8
#: Server-side bound of the real-mode CGI rendezvous (seconds, 1 s polls).
RENDEZVOUS_WAIT_S = 20
#: Client bound for one rendezvous burst (> RENDEZVOUS_WAIT_S).
RENDEZVOUS_CLIENT_TIMEOUT_S = 45.0
ENDPOINTSLICE_TIMEOUT_S = 90.0
DEPLOY_POD_TIMEOUT_S = 180.0
# The create-only RBAC that forces kubectl v1.38's SPDY fallback (`rk.ensure_spdy_fallback_rbac`):
# port-forward to pod / svc / deployment reads those objects (and lists the pods they select).
FALLBACK_SUBRESOURCES = ("pods/portforward",)
FALLBACK_READ_RULES = (
    {"apiGroups": [""], "resources": ["pods", "services"], "verbs": ["get", "list", "watch"]},
    {"apiGroups": ["apps"], "resources": ["deployments", "replicasets"], "verbs": ["get", "list", "watch"]},
)
# Every per-transport row: (requirement, real_only).
REQUIREMENTS: tuple[tuple[str, bool], ...] = (
    ("pf-pod", False),
    ("pf-concurrent-streams", False),
    ("pf-bulk", False),
    ("pf-service", False),
    ("pf-deployment", False),
    ("pf-missing-pod", False),
    ("proxy-nodes", False),
    ("proxy-pods-services", True),
)
ONCE_ROWS = ("upgrade-probe-websocket-portforward", "upgrade-probe-spdy-portforward")

# busybox httpd CGI (`/www/cgi-bin/rv?tag=T&idx=I&n=N`; httpd forks one process
# per connection): each request registers itself under /tmp/rv-T and is HELD
# until N distinct requests of burst T are in flight at once, or
# RENDEZVOUS_WAIT_S one-second polls pass (`rendezvous-timeout c/N`). Pure
# shell + busybox applets of the test image (mkdir, sleep).
RV_CGI = rk.ExecutableFile(
    (
        "#!/bin/sh\n"
        "tag=; idx=; n=\n"
        "IFS='&'\n"
        "for kv in $QUERY_STRING; do\n"
        "  case \"$kv\" in tag=*) tag=${kv#tag=} ;; idx=*) idx=${kv#idx=} ;; n=*) n=${kv#n=} ;; esac\n"
        "done\n"
        "unset IFS\n"
        "printf 'Content-Type: text/plain\\r\\n\\r\\n'\n"
        "case \"$tag:$idx:$n\" in *[!0-9a-f:]* | :* | *::* | *:) echo rendezvous-bad-request; exit 0 ;; esac\n"
        "d=/tmp/rv-$tag\n"
        "mkdir -p \"$d\" && : > \"$d/$idx\"\n"
        "i=0\n"
        "while :; do\n"
        "  c=0\n"
        "  for f in \"$d\"/*; do [ -e \"$f\" ] && c=$((c+1)); done\n"
        "  [ \"$c\" -ge \"$n\" ] && break\n"
        "  i=$((i+1))\n"
        f"  if [ \"$i\" -gt {RENDEZVOUS_WAIT_S} ]; then rm -f \"$d/$idx\"; echo \"rendezvous-timeout $c/$n\"; exit 0; fi\n"
        "  sleep 1\n"
        "done\n"
        "echo \"rendezvous $tag $idx $n\"\n"
    ).encode()
)


def big_blob() -> bytes:
    """Deterministic 4 MiB served by the real-mode httpd (`/www/big.bin`)."""
    out = bytearray()
    block = b"rk-pf-release"
    while len(out) < BIG_BYTES:
        block = hashlib.sha256(block).digest()
        out.extend(block * 64)
    return bytes(out[:BIG_BYTES])


def expected_body(mode: str, port: int, pod: str = "web") -> bytes:
    if mode == rk.MODE_REAL:
        return f"rk-release-web-{port}\n".encode()
    return f"rustkube fake runtime: {NS}/{pod} port {port}\n".encode()


def expected_deploy_bodies(mode: str, pods: Sequence[str]) -> list[bytes]:
    """What `port-forward deployment/web-deploy :8080` may return: real: the
    Deployment's own page (never pod/web's); fake: the fake runtime's body
    naming one of the Deployment's pods."""
    if mode == rk.MODE_REAL:
        return [b"rk-release-deploy-8080\n"]
    return [expected_body(mode, 8080, p) for p in pods]


# ---------------------------------------------------------------------------
# Pure judges (unit-tested, mutation-tested)
# ---------------------------------------------------------------------------


def parse_forwards(text: str) -> dict[int, int]:
    """`Forwarding from 127.0.0.1:L -> R` lines -> {R: L}."""
    return {int(r): int(lp) for lp, r in FORWARD_RE.findall(text)}


def resolve_forwards(text: str, ports: Sequence[int], remote: dict[int, int] | None = None) -> dict[int, int] | None:
    """{requested port: local port} once kubectl printed a `Forwarding from
    127.0.0.1:L -> R` line for every requested port, where R is the port kubectl
    really dials: the pod port itself, or for `svc/...` the Service port's
    resolved targetPort (`remote`), exactly as upstream kubectl prints it."""
    fwd = parse_forwards(text)
    want = {p: (remote or {}).get(p, p) for p in ports}
    if not all(r in fwd for r in want.values()):
        return None
    return {p: fwd[r] for p, r in want.items()}


def parse_proxy_port(text: str) -> int | None:
    m = PROXY_RE.search(text)
    return int(m.group(1)) if m else None


def judge_http(results: list[tuple[int, bytes]], want: bytes | Sequence[bytes], what: str) -> list[str]:
    """Every response 200 with exactly `want` (or one of `want`)."""
    wants = [want] if isinstance(want, bytes) else list(want)
    errs = []
    for i, (status, body) in enumerate(results):
        if status != 200:
            errs.append(f"{what} #{i}: HTTP {status} (non-200 fails the gate)")
        elif body not in wants:
            errs.append(f"{what} #{i}: body {body[:120]!r}, want {' or '.join(repr(w) for w in wants[:3]) or 'nothing'}")
    if not results:
        errs.append(f"{what}: no responses")
    return errs


def judge_discovery(doc: dict[str, Any]) -> list[str]:
    names = {r.get("name") for r in doc.get("resources") or []}
    return [f"/api/v1 lacks subresource {s}" for s in DISCOVERY_SUBRESOURCES if s not in names]


def judge_not_found(status: int, what: str) -> list[str]:
    return [] if status == 404 else [f"{what}: HTTP {status}, want 404"]


def judge_raw_not_found(rc: int, stderr: str) -> bool:
    """`kubectl get --raw` of a missing proxy target: clean failure + NotFound."""
    return 0 < rc < 124 and ("(NotFound)" in stderr or " not found" in stderr)


def judge_bulk(got: bytes, want: bytes, what: str) -> list[str]:
    if got == want:
        return []
    return [f"{what}: {len(got)} bytes sha256 {hashlib.sha256(got).hexdigest()[:16]}, want {len(want)} bytes sha256 {hashlib.sha256(want).hexdigest()[:16]}"]


def endpointslice_errors(doc: dict[str, Any], service: str, target_ports: Sequence[int]) -> list[str]:
    """The Service's EndpointSlices (a `discovery.k8s.io/v1` list) are ready,
    judged PER SLICE: every target port must be advertised by at least one
    slice labelled `kubernetes.io/service-name=<service>` that ITSELF has a
    ready endpoint address (`conditions.ready` true; unset means ready, per the
    EndpointSlice API). A ready slice for one port plus an unready slice for
    another never adds up to readiness. Legacy `Endpoints` never count."""
    slices = [
        s for s in doc.get("items") or []
        if s.get("kind", "EndpointSlice") == "EndpointSlice"
        and ((s.get("metadata") or {}).get("labels") or {}).get("kubernetes.io/service-name") == service
    ]  # fmt: skip
    if not slices:
        return [f"no EndpointSlice labelled kubernetes.io/service-name={service}"]
    ready_ports: set[Any] = set()  # ports of slices that have a ready address themselves
    all_ports: set[Any] = set()
    any_ready = False
    for sl in slices:
        ready = [
            a for ep in sl.get("endpoints") or []
            if (ep.get("conditions") or {}).get("ready", True) is not False for a in ep.get("addresses") or []
        ]  # fmt: skip
        ports = {p.get("port") for p in sl.get("ports") or []}
        all_ports |= ports
        if ready:
            any_ready = True
            ready_ports |= ports
    errs = [] if any_ready else [f"EndpointSlice(s) of {service} have no ready endpoint address"]
    missing = [p for p in target_ports if p not in all_ports]
    if missing:
        errs.append(f"EndpointSlice(s) of {service} lack target port(s) {missing} (have {sorted(x for x in all_ports if x is not None)})")
    unready = [p for p in target_ports if p in all_ports and p not in ready_ports]
    if unready and any_ready:
        errs.append(f"target port(s) {unready} of {service} are advertised only by EndpointSlice(s) without a ready endpoint address")
    return errs


def rendezvous_path(tag: str, idx: int, n: int) -> str:
    return f"/cgi-bin/rv?tag={tag}&idx={idx}&n={n}"


def judge_rendezvous(results: Sequence[Any], tag: str, n: int) -> list[str]:
    """Every one of the `n` requests answered 200 `rendezvous <tag> <idx> <n>`:
    the responder held them all until all `n` were in flight together."""
    errs = []
    if len(results) != n:
        errs.append(f"rendezvous: {len(results)} results, want {n}")
    for i, r in enumerate(results):
        want = f"rendezvous {tag} {i} {n}\n".encode()
        if isinstance(r, BaseException) or r is None:
            errs.append(f"stream #{i}: no response ({type(r).__name__}: {r})")
        elif r[0] != 200 or r[1] != want:
            errs.append(f"stream #{i}: HTTP {r[0]} {r[1][:80]!r}, want {want!r} (streams were not active at the same time)")
    return errs


def http_rendezvous_errors(port: int, n: int, timeout: float | None = None, get: Callable[..., tuple[int, bytes]] = rk.http_get) -> list[str]:
    """`n` concurrent GETs of the rendezvous CGI through the forward (`port`)."""
    timeout = RENDEZVOUS_CLIENT_TIMEOUT_S if timeout is None else timeout
    tag = secrets.token_hex(6)
    results: list[Any] = [None] * n

    def one(i: int) -> None:
        try:
            results[i] = get("127.0.0.1", port, rendezvous_path(tag, i, n), timeout=timeout)
        except Exception as exc:  # noqa: BLE001 - recorded as this stream's failure
            results[i] = exc

    threads = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(n)]
    for t in threads:
        rk.start_signal_blocked(t)
    for t in threads:
        t.join(timeout + 5)
    return judge_rendezvous(results, tag, n)


def _echo_phase(socks: Sequence[socket.socket], msgs: Sequence[bytes], deadline: float, phase: str, n: int) -> list[str]:
    """Send `msgs[i]` on every socket, then read every echo back; NOTHING is
    closed or half-closed here. One error per stream that did not echo."""
    errs: list[str] = []
    for i, (s, m) in enumerate(zip(socks, msgs)):
        try:
            s.settimeout(max(0.01, deadline - time.monotonic()))
            s.sendall(m)
        except OSError as exc:
            errs.append(f"stream #{i}: {phase}: send failed while all {n} streams were open ({exc}) (streams were not active at the same time)")
    for i, (s, m) in enumerate(zip(socks, msgs)):
        if any(e.startswith(f"stream #{i}:") for e in errs):
            continue
        got = b""
        while len(got) < len(m):
            left = deadline - time.monotonic()
            if left <= 0:
                break
            s.settimeout(left)
            try:
                chunk = s.recv(len(m) - len(got))
            except (socket.timeout, TimeoutError, OSError):
                break
            if not chunk:
                break
            got += chunk
        if got != m:
            errs.append(f"stream #{i}: {phase}: echoed {got!r} while all {n} streams were open, want {m!r} (streams were not active at the same time)")
    return errs


def echo_rendezvous_errors(port: int, n: int, timeout: float | None = None) -> list[str]:
    """`n` byte streams through the forward (`port`) held open TOGETHER, with
    a two-phase barrier: all `n` sockets are opened; phase 1 sends a nonce on
    every one and reads every echo back WITHOUT closing any; only after all `n`
    completed phase 1 does phase 2 send a second nonce on every one of the
    STILL-OPEN sockets and require all `n` echoes again. A responder that
    serves streams one after another (even one that echoes a line and closes
    each stream before accepting the next) fails phase 1 or phase 2."""
    timeout = RENDEZVOUS_CLIENT_TIMEOUT_S if timeout is None else timeout
    socks: list[socket.socket] = []
    errs: list[str] = []
    try:
        for _ in range(n):
            socks.append(socket.create_connection(("127.0.0.1", port), timeout=timeout))
        deadline = time.monotonic() + timeout
        nonces = [f"rv1-{secrets.token_hex(6)}-{i}\n".encode() for i in range(n)]
        errs = _echo_phase(socks, nonces, deadline, "phase 1", n)
        if not errs:  # every stream answered phase 1 and all are still open: the barrier
            nonces = [f"rv2-{secrets.token_hex(6)}-{i}\n".encode() for i in range(n)]
            errs = _echo_phase(socks, nonces, time.monotonic() + timeout, "phase 2 (after all streams completed phase 1)", n)
    except OSError as exc:
        errs.append(f"opening {n} concurrent streams: {exc}")
    finally:
        for s in socks:
            s.close()
    return errs


def fetch_seq(port: int, path: str, n: int = 3, get: Callable[..., tuple[int, bytes]] = rk.http_get) -> list[tuple[int, bytes]]:
    return [get("127.0.0.1", port, path) for _ in range(n)]


def running_pod_names(doc: dict[str, Any], container: str) -> list[str]:
    return sorted((p.get("metadata") or {}).get("name", "") for p in doc.get("items") or [] if rk.pod_running(p, [container]))


# ---------------------------------------------------------------------------
# Suite
# ---------------------------------------------------------------------------


class PfSuite(rk.Suite):
    gate = GATE
    namespace = NS

    @classmethod
    def required_rows(cls, slots: Sequence[str]) -> rk.RequiredRows:
        rows: rk.RequiredRows = {"setup": rk.ROW_PASS, **{n: rk.ROW_PASS for n in ONCE_ROWS}}
        for slot in slots:
            rows[f"[{slot}] discovery"] = rk.ROW_PASS
            rows.update(rk.transport_rows(slot, REQUIREMENTS))
        return rows

    def __init__(self, ctx: rk.Context) -> None:
        super().__init__(ctx)
        self.deploy_pods: list[str] = []

    def image_files(self) -> dict[str, bytes]:
        return {
            "www/index.html": expected_body(rk.MODE_REAL, 8080),
            "www2/index.html": expected_body(rk.MODE_REAL, 8081),
            "www/big.bin": big_blob(),
            "www/cgi-bin/rv": RV_CGI,
            "www-deploy/index.html": expected_deploy_bodies(rk.MODE_REAL, [])[0],
        }

    def setup(self, k: rk.Kubectl) -> None:
        rk.ensure_namespace(k, NS)
        k.apply({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "web", "namespace": NS, "labels": {"app": "web"}},
            "spec": {"terminationGracePeriodSeconds": 1, "containers": [{
                "name": "http", "image": self.ctx.image, "imagePullPolicy": "IfNotPresent",
                "command": ["sh", "-c", "httpd -f -p 8080 -h /www & httpd -f -p 8081 -h /www2 & wait"],
                "ports": [{"containerPort": 8080, "name": "a"}, {"containerPort": 8081, "name": "b"}],
            }]},
        })  # fmt: skip
        k.apply({
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "web", "namespace": NS},
            "spec": {"selector": {"app": "web"}, "ports": [
                {"name": "a", "port": 80, "targetPort": 8080}, {"name": "b", "port": 81, "targetPort": 8081},
            ]},
        })  # fmt: skip
        # Its pod is awaited by pf-deployment itself (a broken Deployment fails that row only).
        k.apply({
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": DEPLOY, "namespace": NS},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"app": DEPLOY}}, "template": {
                "metadata": {"labels": {"app": DEPLOY}},
                "spec": {"terminationGracePeriodSeconds": 1, "containers": [{
                    "name": "http", "image": self.ctx.image, "imagePullPolicy": "IfNotPresent",
                    "command": ["sh", "-c", "exec httpd -f -p 8080 -h /www-deploy"],
                    "ports": [{"containerPort": 8080, "name": "a"}],
                }]},
            }},
        })  # fmt: skip
        rk.wait_pod_running(k, NS, "web", ["http"], timeout=180)
        rk.ensure_spdy_fallback_rbac(k, NS, FALLBACK_SUBRESOURCES, FALLBACK_READ_RULES)
        if self.ctx.real:
            # services/proxy dials the Service's EndpointSlice addresses (never legacy Endpoints).
            last: list[str] = []

            def ready() -> bool:
                nonlocal last
                r = k.run("get", "endpointslices.discovery.k8s.io", "-n", NS, "-l", "kubernetes.io/service-name=web", "-o", "json", timeout=10)
                last = endpointslice_errors(json.loads(r.stdout), "web", sorted(SERVICE_PORTS.values())) if r.rc == 0 else [r.brief()]
                return not last

            rk.wait_until(f"a ready EndpointSlice of {NS}/web", ready, ENDPOINTSLICE_TIMEOUT_S, on_timeout=lambda: "; ".join(last))

    def wait_deploy_pods(self, k: rk.Kubectl) -> list[str]:
        if not self.deploy_pods:
            def probe() -> list[str]:
                r = k.run("get", "pods", "-n", NS, "-l", f"app={DEPLOY}", "-o", "json", timeout=20)
                return running_pod_names(json.loads(r.stdout), "http") if r.rc == 0 else []

            self.deploy_pods = rk.wait_until(f"a running pod of deployment {NS}/{DEPLOY}", probe, DEPLOY_POD_TIMEOUT_S)
        return self.deploy_pods

    def run_slot(self, k: rk.Kubectl, g: rk.Gate) -> None:
        def t_discovery() -> str:
            doc = json.loads(k.ok("get", "--raw", "/api/v1").stdout)
            errs = judge_discovery(doc)
            rk.expect(not errs, errs)
            return ", ".join(DISCOVERY_SUBRESOURCES)

        g.check(f"[{k.slot}] discovery", t_discovery)
        for transport in rk.TRANSPORTS:
            if transport == "spdy" and not rk.spdy_leg_available(k.slot):
                self.spdy_opt_out_removed(k, g)
            self.run_transport(k, g, transport)

    def spdy_opt_out_removed(self, k: rk.Kubectl, g: rk.Gate) -> None:
        def t_opt_out() -> str:
            b, _fwd = self.forward(k, "spdy", "pod/web", [8080])
            b.stop(signal.SIGINT)
            errs = rk.bg_capture_errors(b, "port-forward (SPDY opt-out probe)")
            errs += rk.spdy_opt_out_errors(k.slot, "portforward", rk.transport_evidence(b.stderr()))
            rk.expect(not errs, errs)
            return "KUBECTL_PORT_FORWARD_WEBSOCKETS=false is ignored: WebSocket offered first"

        g.check(f"[{k.slot}/spdy] spdy-opt-out-removed", t_opt_out)

    def forward(self, k: rk.Kubectl, t: str, target: str, ports: list[int], remote: dict[int, int] | None = None) -> tuple[rk.BgProc, dict[int, int]]:
        """`kubectl port-forward -v=8 <target> :<p>...`; returns {requested port:
        local port}. `remote` maps a Service port to the targetPort kubectl
        resolves and prints (`-> 8080` for `svc/web :80`)."""
        args = ["port-forward", "-v=8", "-n", NS, target, *[f":{p}" for p in ports], "--address", "127.0.0.1"]
        b = k.bg(*args, transport=t)
        try:
            fwd = b.wait_for(lambda txt: resolve_forwards(txt, ports, remote), f"port-forward {target}", timeout=60)
        except BaseException:
            b.stop(signal.SIGINT)
            raise
        return b, fwd

    def run_transport(self, k: rk.Kubectl, g: rk.Gate, t: str) -> None:
        mode, s, node = self.ctx.mode, f"[{k.slot}/{t}]", self.ctx.node_name
        fb = rk.spdy_via_fallback(k.slot, t)  # forced create-only RBAC fallback (kubectl v1.38 SPDY leg)

        def conn(what: str, b: Any) -> list[str]:
            """The STOPPED port-forward's transcript: complete (R4 P1-8), and every
            streaming request on transport `t` with its own 101 (R4 P1-2)."""
            return rk.bg_capture_errors(b, what) + rk.connection_errors(what, t, "portforward", b.stderr(), via_fallback=fb)

        def t_pod() -> str:
            b, fwd = self.forward(k, t, "pod/web", [8080, 8081])
            try:
                errs = []
                for port in (8080, 8081):
                    errs += judge_http(fetch_seq(fwd[port], "/"), expected_body(mode, port), f"forward :{port}")
                rk.expect(b.alive(), f"port-forward exited: {rk.strip_klog(b.stderr())[-300:]!r}")
            finally:
                b.stop(signal.SIGINT)
            errs += conn("port-forward pod/web", b)
            rk.expect(not errs, errs)
            return f"8080->{fwd[8080]}, 8081->{fwd[8081]}, 3 requests each, {t}"

        def t_concurrent() -> str:
            b, fwd = self.forward(k, t, "pod/web", [8080])
            try:
                if mode == rk.MODE_REAL:
                    errs = http_rendezvous_errors(fwd[8080], CONCURRENT_STREAMS)
                else:
                    errs = echo_rendezvous_errors(fwd[8080], CONCURRENT_STREAMS)
            finally:
                b.stop(signal.SIGINT)
            errs += conn("port-forward pod/web (concurrent)", b)
            rk.expect(not errs, errs)
            how = "server-side rendezvous" if mode == rk.MODE_REAL else "held-open echo rendezvous"
            return f"{CONCURRENT_STREAMS} streams active at once ({how})"

        def t_bulk() -> str:
            b, fwd = self.forward(k, t, "pod/web", [8080])
            try:
                if mode == rk.MODE_REAL:
                    status, body = rk.http_get("127.0.0.1", fwd[8080], "/big.bin", timeout=60)
                    errs = [f"HTTP {status}"] if status != 200 else judge_bulk(body, big_blob(), "GET /big.bin")
                else:
                    data = os.urandom(BIG_BYTES)
                    errs = judge_bulk(rk.tcp_echo("127.0.0.1", fwd[8080], data, timeout=60), data, "raw TCP echo")
            finally:
                b.stop(signal.SIGINT)
            errs += conn("port-forward pod/web (bulk)", b)
            rk.expect(not errs, errs)
            return f"{BIG_BYTES} bytes identical"

        def t_service() -> str:
            b, fwd = self.forward(k, t, "svc/web", [80], remote={80: SERVICE_PORTS[80]})
            try:
                errs = judge_http(fetch_seq(fwd[80], "/"), expected_body(mode, SERVICE_PORTS[80]), "svc/web :80")
            finally:
                b.stop(signal.SIGINT)
            errs += conn("port-forward svc/web", b)
            rk.expect(not errs, errs)
            return f"svc/web:80 -> targetPort {SERVICE_PORTS[80]} via {fwd[80]}"

        def t_deployment() -> str:
            pods = self.wait_deploy_pods(k)
            b, fwd = self.forward(k, t, f"deployment/{DEPLOY}", [8080])
            try:
                errs = judge_http(fetch_seq(fwd[8080], "/"), expected_deploy_bodies(mode, pods), f"deployment/{DEPLOY} :8080")
            finally:
                b.stop(signal.SIGINT)
            errs += conn(f"port-forward deployment/{DEPLOY}", b)
            rk.expect(not errs, errs)
            return f"deployment/{DEPLOY}:8080 -> {pods} via {fwd[8080]}"

        def t_missing() -> str:
            r = k.run("port-forward", "-n", NS, "pod/nope", ":8080", transport=t, timeout=60)
            rk.expect(0 < r.rc < 124 and 'pods "nope" not found' in r.err, r.brief())
            return "404"

        def with_proxy(fn: Callable[[int], list[str]]) -> list[str]:
            b = k.bg("proxy", "--port=0", "--address=127.0.0.1", transport=t)
            try:
                port = b.wait_for(lambda txt: parse_proxy_port(txt), "kubectl proxy", timeout=30)
                errs = fn(port)
            finally:
                b.stop(signal.SIGINT)
            return errs + rk.bg_capture_errors(b, "kubectl proxy")

        def t_nodes() -> str:
            def via_proxy(port: int) -> list[str]:
                errs = judge_http([rk.http_get("127.0.0.1", port, f"/api/v1/nodes/{node}/proxy/healthz")], b"ok", "kubectl proxy nodes/proxy/healthz")
                st, _ = rk.http_get("127.0.0.1", port, f"/api/v1/namespaces/{NS}/pods/nope:8080/proxy/")
                return errs + judge_not_found(st, "kubectl proxy pods/nope:8080/proxy")

            errs = with_proxy(via_proxy)
            r = k.run("get", "--raw", f"/api/v1/nodes/{node}/proxy/healthz", transport=t)
            if (r.rc, r.stdout) != (0, "ok"):
                errs.append(f"get --raw nodes/proxy/healthz: {r.brief()}")
            r = k.run("get", "--raw", f"/api/v1/namespaces/{NS}/pods/nope:8080/proxy/", transport=t)
            if not judge_raw_not_found(r.rc, r.err):
                errs.append(f"get --raw missing pods/proxy must fail with NotFound: {r.brief()}")
            rk.expect(not errs, errs)
            return "nodes/proxy 200 ok, missing pods/proxy 404"

        def t_pods_services() -> str:
            paths = {f"/api/v1/namespaces/{NS}/pods/web:{p}/proxy/": p for p in (8080, 8081)}
            paths.update({f"/api/v1/namespaces/{NS}/services/web:{sp}/proxy/": tp for sp, tp in SERVICE_PORTS.items()})

            def via_proxy(port: int) -> list[str]:
                errs = []
                for path, p in paths.items():
                    errs += judge_http([rk.http_get("127.0.0.1", port, path)], expected_body(mode, p), f"kubectl proxy {path}")
                return errs

            errs = with_proxy(via_proxy)
            for path, p in paths.items():
                r = k.run("get", "--raw", path, transport=t)
                if r.rc != 0 or r.out != expected_body(mode, p):
                    errs.append(f"get --raw {path}: {r.brief()}")
            rk.expect(not errs, errs)
            return "pods/proxy :8080/:8081, services/proxy :80/:81"

        fns: dict[str, Callable[[], str]] = {
            "pf-pod": t_pod, "pf-concurrent-streams": t_concurrent, "pf-bulk": t_bulk, "pf-service": t_service,
            "pf-deployment": t_deployment, "pf-missing-pod": t_missing, "proxy-nodes": t_nodes,
            "proxy-pods-services": t_pods_services,
        }  # fmt: skip
        for name, real_only in REQUIREMENTS:
            g.check(f"{s} {name}", fns[name], real_only=real_only, why="pods/services proxy dial the pod network" if real_only else "")

    def run_once(self, g: rk.Gate) -> None:
        ep = self.ctx.endpoint
        path = f"/api/v1/namespaces/{NS}/pods/web/portforward"

        def t_ws() -> str:
            rk.expect(ep is not None, "no API endpoint")
            errs = rk.probe_ws_handshake(ep, path, ["SPDY/3.1+portforward.k8s.io"], "SPDY/3.1+portforward.k8s.io")
            rk.expect(not errs, errs)
            return "101, SPDY/3.1+portforward.k8s.io"

        def t_spdy() -> str:
            rk.expect(ep is not None, "no API endpoint")
            errs = rk.probe_spdy(ep, path, ["portforward.k8s.io"], "portforward.k8s.io")
            rk.expect(not errs, errs)
            return "101, portforward.k8s.io"

        g.check(ONCE_ROWS[0], t_ws)
        g.check(ONCE_ROWS[1], t_spdy)


def main(argv: list[str] | None = None) -> int:
    return rk.main_for(
        GATE, PfSuite, "Release stage of test-kubectl-port-forward-proxy (shipped rustkube-server-single)",
        "/tmp/rk-kubectl-pf-release", HERE / "test_pf_release_unit.py", argv,
    )  # fmt: skip


if __name__ == "__main__":
    sys.exit(main())
