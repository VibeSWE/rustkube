#!/usr/bin/env python3
"""Unit + mock tests of the release `test-kubectl-port-forward-proxy` stage
(`pf_release.py`) and, through the imported classes, of the shared driver.
`pf_release.py --self-test` runs exactly this module."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
LIB = HERE.parent / "kubectl-logs"
for _p in (HERE, LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import pf_release as pf  # noqa: E402
import rk_release as rk  # noqa: E402
import rk_release_testlib as tl  # noqa: E402
from test_rk_release_unit import (  # noqa: E402,F401 - re-exported so --self-test covers the shared driver
    LibArgvTests,
    LibCliTests,
    LibMiscTests,
    LibProbeTests,
    LibPtyTests,
    LibRunGateTests,
    LibServerLifecycleTests,
    LibTeardownTests,
    LibTransportTests,
    LibVerdictTests,
)

NODE = rk.NODE_NAME


def discovery(drop: str = "") -> dict[str, Any]:
    names = ["pods", "services", "nodes", *pf.DISCOVERY_SUBRESOURCES]
    return {"kind": "APIResourceList", "resources": [{"name": n} for n in names if n != drop]}


class JudgeTests(unittest.TestCase):
    def test_parse(self) -> None:
        text = (
            "Forwarding from 127.0.0.1:40001 -> 8080\nForwarding from [::1]:40001 -> 8080\n"
            "Forwarding from 127.0.0.1:40002 -> 8081\nHandling connection for 40001\n"
        )
        self.assertEqual(pf.parse_forwards(text), {8080: 40001, 8081: 40002})
        self.assertEqual(pf.parse_forwards("Forwarding from [::1]:1 -> 8080\n"), {})
        self.assertEqual(pf.parse_proxy_port("Starting to serve on 127.0.0.1:8001\n"), 8001)

    def test_service_forward_resolves_target_port(self) -> None:
        """P1-5: for `svc/web :80` (targetPort 8080) real kubectl prints `-> 8080`."""
        real = "Forwarding from 127.0.0.1:40001 -> 8080\nForwarding from [::1]:40001 -> 8080\n"
        self.assertEqual(pf.resolve_forwards(real, [80], {80: 8080}), {80: 40001})
        self.assertIsNone(pf.resolve_forwards("Forwarding from 127.0.0.1:40001 -> 80\n", [80], {80: 8080}))
        self.assertIsNone(pf.resolve_forwards(real, [80]))  # without the mapping, `-> 80` is awaited (and never comes)
        both = "Forwarding from 127.0.0.1:1 -> 8080\nForwarding from 127.0.0.1:2 -> 8081\n"
        self.assertEqual(pf.resolve_forwards(both, [8080, 8081]), {8080: 1, 8081: 2})
        self.assertIsNone(pf.resolve_forwards(both[: both.index("\n") + 1], [8080, 8081]))
        self.assertEqual(pf.SERVICE_PORTS[80], 8080)
        self.assertIsNone(pf.parse_proxy_port("Starting to serve on [::]:8001\n"))

    def test_http(self) -> None:
        self.assertEqual(pf.judge_http([(200, b"a"), (200, b"a")], b"a", "x"), [])
        self.assertTrue(pf.judge_http([(200, b"a"), (502, b"a")], b"a", "x"))  # non-200 fails
        self.assertTrue(pf.judge_http([(200, b"b")], b"a", "x"))
        self.assertTrue(pf.judge_http([], b"a", "x"))
        self.assertEqual(pf.judge_not_found(404, "x"), [])
        self.assertTrue(pf.judge_not_found(200, "x"))
        self.assertTrue(pf.judge_not_found(502, "x"))

    def test_discovery(self) -> None:
        self.assertEqual(pf.judge_discovery(discovery()), [])
        for s in pf.DISCOVERY_SUBRESOURCES:
            self.assertEqual(pf.judge_discovery(discovery(drop=s)), [f"/api/v1 lacks subresource {s}"])

    def test_raw_not_found_and_bulk(self) -> None:
        self.assertTrue(pf.judge_raw_not_found(1, 'Error from server (NotFound): pods "nope" not found'))
        self.assertFalse(pf.judge_raw_not_found(0, 'Error from server (NotFound): pods "nope" not found'))
        self.assertFalse(pf.judge_raw_not_found(1, "Error from server (ServiceUnavailable): no endpoints"))
        blob = pf.big_blob()
        self.assertEqual(len(blob), pf.BIG_BYTES)
        self.assertEqual(blob, pf.big_blob())  # deterministic: the image and the check agree
        self.assertEqual(pf.judge_bulk(blob, blob, "x"), [])
        self.assertTrue(pf.judge_bulk(blob[:-1], blob, "x"))

    def test_expected_bodies(self) -> None:
        self.assertEqual(pf.expected_body(rk.MODE_FAKE, 8081), f"rustkube fake runtime: {pf.NS}/web port 8081\n".encode())
        files = pf.PfSuite(rk.Context(rk.MODE_REAL, pathlib.Path("/x"), pathlib.Path("/x"), NODE, "i", 0)).image_files()
        self.assertEqual(files["www/index.html"], pf.expected_body(rk.MODE_REAL, 8080))
        self.assertEqual(files["www2/index.html"], pf.expected_body(rk.MODE_REAL, 8081))


class ConcurrencyTests(unittest.TestCase):
    """R2 P1-3: pf-concurrent-streams needs the streams simultaneously active
    at the responder; a serializing responder fails, genuine concurrency passes."""

    def test_http_rendezvous(self) -> None:
        ok = tl.HttpBackend({}, rendezvous_wait_s=2.0)
        self.addCleanup(ok.close)
        self.assertEqual(pf.http_rendezvous_errors(ok.port, pf.CONCURRENT_STREAMS, timeout=10), [])
        serial = tl.HttpBackend({}, rendezvous_wait_s=0.3, serialize=True)
        self.addCleanup(serial.close)
        errs = pf.http_rendezvous_errors(serial.port, 4, timeout=5)
        self.assertEqual(len(errs), 4, errs)  # every stream: `rendezvous-timeout`, never released together
        self.assertTrue(all("not active at the same time" in e for e in errs), errs)

    def test_echo_rendezvous(self) -> None:
        ok = tl.EchoBackend()
        self.addCleanup(ok.close)
        self.assertEqual(pf.echo_rendezvous_errors(ok.port, pf.CONCURRENT_STREAMS, timeout=10), [])
        serial = tl.EchoBackend(serialize=True)
        self.addCleanup(serial.close)
        errs = pf.echo_rendezvous_errors(serial.port, 4, timeout=1.0)
        self.assertEqual(len(errs), 3, errs)  # stream #0 is served; #1..#3 wait for it to close -> never echoed

    def test_echo_rendezvous_rejects_a_serial_close_responder(self) -> None:
        """R3 P1-6: a strictly serial responder that accepts ONE connection,
        echoes one nonce, closes it and only then accepts the next passed the
        old one-shot check (every phase-1 echo arrives). The two-phase barrier
        fails it: after every stream completed phase 1, the earlier streams are
        gone and cannot echo phase 2."""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        self.addCleanup(srv.close)
        served: list[int] = []

        def serve() -> None:
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                with c, contextlib.suppress(OSError):
                    line = b""
                    while not line.endswith(b"\n"):
                        chunk = c.recv(4096)
                        if not chunk:
                            break
                        line += chunk
                    c.sendall(line)
                    served.append(1)
                    c.shutdown(socket.SHUT_RDWR)

        threading.Thread(target=serve, daemon=True).start()
        errs = pf.echo_rendezvous_errors(srv.getsockname()[1], pf.CONCURRENT_STREAMS, timeout=3.0)
        self.assertEqual(len(served), pf.CONCURRENT_STREAMS, "phase 1 completed on every stream (the old check passed here)")
        self.assertTrue(errs)
        self.assertTrue(all("phase 2" in e for e in errs), errs)
        self.assertEqual(len(errs), pf.CONCURRENT_STREAMS, errs)

    def test_echo_rendezvous_phase2_on_still_open_streams(self) -> None:
        """A genuinely concurrent echo answers both phases on all 8 sockets;
        the client never closes a socket between the phases."""
        ok = tl.EchoBackend()
        self.addCleanup(ok.close)
        client = threading.get_ident()  # only the client's calls (the backend's threads echo too)
        closes: list[int] = []
        real_close = socket.socket.close

        def close(sock: socket.socket) -> None:
            if threading.get_ident() == client:
                closes.append(1)
            real_close(sock)

        sent: list[bytes] = []
        real_sendall = socket.socket.sendall

        def sendall(sock: socket.socket, data: bytes, *a: Any) -> None:
            if threading.get_ident() == client:
                sent.append(bytes(data))
                self.assertEqual(closes, [], "no stream is closed before every phase completed")
            return real_sendall(sock, data, *a)

        with mock.patch.object(socket.socket, "sendall", sendall), mock.patch.object(socket.socket, "close", close):
            self.assertEqual(pf.echo_rendezvous_errors(ok.port, pf.CONCURRENT_STREAMS, timeout=10), [])
        self.assertEqual([m[:4] for m in sent], [b"rv1-"] * pf.CONCURRENT_STREAMS + [b"rv2-"] * pf.CONCURRENT_STREAMS)

    def test_judge_rendezvous(self) -> None:
        good = [(200, f"rendezvous t {i} 3\n".encode()) for i in range(3)]
        self.assertEqual(pf.judge_rendezvous(good, "t", 3), [])
        self.assertTrue(pf.judge_rendezvous(good[:2], "t", 3))
        self.assertTrue(pf.judge_rendezvous([*good[:2], (200, b"rendezvous-timeout 1/3\n")], "t", 3))
        self.assertTrue(pf.judge_rendezvous([*good[:2], TimeoutError("x")], "t", 3))
        self.assertTrue(pf.judge_rendezvous([good[1], good[0], good[2]], "t", 3))  # cross-talk

    def test_cgi_is_executable_and_bounded(self) -> None:
        self.assertIsInstance(pf.RV_CGI, rk.ExecutableFile)
        files = pf.PfSuite(rk.Context(rk.MODE_REAL, pathlib.Path("/x"), pathlib.Path("/x"), NODE, "i", 0)).image_files()
        self.assertIs(files["www/cgi-bin/rv"], pf.RV_CGI)
        text = pf.RV_CGI.decode()
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        self.assertIn(f'-gt {pf.RENDEZVOUS_WAIT_S} ]', text)
        self.assertLess(pf.RENDEZVOUS_WAIT_S, pf.RENDEZVOUS_CLIENT_TIMEOUT_S)

    @unittest.skipUnless(shutil.which("sh"), "POSIX sh needed")
    def test_cgi_script_rendezvous_semantics(self) -> None:
        """The CGI itself (run by the host's sh, /tmp redirected): N concurrent
        invocations are released together; a lone one times out (bounded)."""
        with tempfile.TemporaryDirectory() as d:
            script = pathlib.Path(d) / "rv"
            script.write_bytes(pf.RV_CGI.replace(b"/tmp/rv-", (d + "/rv-").encode()).replace(f"-gt {pf.RENDEZVOUS_WAIT_S} ]".encode(), b"-gt 2 ]"))
            script.chmod(0o755)

            def run(q: str) -> subprocess.Popen:
                return subprocess.Popen(["sh", str(script)], env={"QUERY_STRING": q, "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                                        stdout=subprocess.PIPE)  # fmt: skip

            procs = [run(f"tag=abc&idx={i}&n=3") for i in range(3)]
            outs = [p.communicate(timeout=30)[0] for p in procs]
            self.assertEqual(outs, [f"Content-Type: text/plain\r\n\r\nrendezvous abc {i} 3\n".encode() for i in range(3)])
            lone = run("tag=def&idx=0&n=2").communicate(timeout=30)[0]
            self.assertEqual(lone, b"Content-Type: text/plain\r\n\r\nrendezvous-timeout 1/2\n")
            bad = run("tag=../x&idx=0&n=2").communicate(timeout=30)[0]
            self.assertEqual(bad, b"Content-Type: text/plain\r\n\r\nrendezvous-bad-request\n")


class EndpointSliceTests(unittest.TestCase):
    """R2 P1-1: setup waits for the Service's ready EndpointSlice (never legacy Endpoints)."""

    def doc(self, ready: object = True, ports: tuple[int, ...] = (8080, 8081), service: str = "web", addresses: tuple[str, ...] = ("10.244.0.5",)) -> dict[str, Any]:
        cond = {} if ready is None else {"ready": ready}
        return {"kind": "List", "items": [{
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": f"{service}-x", "labels": {"kubernetes.io/service-name": service}},
            "endpoints": [{"addresses": list(addresses), "conditions": cond}],
            "ports": [{"port": p, "protocol": "TCP"} for p in ports],
        }]}  # fmt: skip

    def test_ready(self) -> None:
        self.assertEqual(pf.endpointslice_errors(self.doc(), "web", [8080, 8081]), [])
        self.assertEqual(pf.endpointslice_errors(self.doc(ready=None), "web", [8080, 8081]), [])  # unset = ready (API)

    def test_not_ready(self) -> None:
        cases = {
            "not ready": self.doc(ready=False),
            "no address": self.doc(addresses=()),
            "port missing": self.doc(ports=(8080,)),
            "other service": self.doc(service="other"),
            "no slices": {"kind": "List", "items": []},
            "legacy Endpoints": {"kind": "List", "items": [{"kind": "Endpoints", "metadata": {"name": "web", "labels": {"kubernetes.io/service-name": "web"}},
                                                             "subsets": [{"addresses": [{"ip": "10.244.0.5"}], "ports": [{"port": 8080}, {"port": 8081}]}]}]},
        }  # fmt: skip
        for name, doc in cases.items():
            with self.subTest(name):
                self.assertTrue(pf.endpointslice_errors(doc, "web", [8080, 8081]), name)

    def slices(self, *specs: tuple[bool, tuple[int, ...]]) -> dict[str, Any]:
        """One slice per (ready, ports) spec, each with its own address."""
        items = []
        for i, (ready, ports) in enumerate(specs):
            items += self.doc(ready=ready, ports=ports, addresses=(f"10.244.0.{5 + i}",))["items"]
            items[-1]["metadata"]["name"] = f"web-{i}"
        return {"kind": "List", "items": items}

    def test_readiness_is_per_slice(self) -> None:
        """R3 P1-7: a ready slice advertising only 8080 plus an UNREADY slice
        advertising only 8081 is not ready (8081 has no ready address)."""
        errs = pf.endpointslice_errors(self.slices((True, (8080,)), (False, (8081,))), "web", [8080, 8081])
        self.assertTrue(errs)
        self.assertTrue(any("[8081]" in e and "without a ready endpoint address" in e for e in errs), errs)
        self.assertTrue(pf.endpointslice_errors(self.slices((False, (8080,)), (True, (8081,))), "web", [8080, 8081]))
        self.assertTrue(pf.endpointslice_errors(self.slices((True, ()), (False, (8080, 8081))), "web", [8080, 8081]))
        # Each port on its own ready slice, or both on one ready slice next to an unready one: ready.
        self.assertEqual(pf.endpointslice_errors(self.slices((True, (8080,)), (True, (8081,))), "web", [8080, 8081]), [])
        self.assertEqual(pf.endpointslice_errors(self.slices((True, (8080, 8081)), (False, (8081,))), "web", [8080, 8081]), [])


# ---------------------------------------------------------------------------
# Scripted end-to-end of PfSuite: kubectl answers + real HTTP/TCP backends
# behind the "forwarded" ports + mock mTLS API server for the upgrade probes.
# ---------------------------------------------------------------------------

DEPLOY_POD = f"{pf.DEPLOY}-5d8f9-abcde"
#: The mock rendezvous holds each request up to this long for its whole burst:
#: generous, so 8 concurrent clients never flake on a loaded host (the
#: serializing world uses SERIAL_RV_WAIT_S: it is meant to time out).
MOCK_RV_WAIT_S = 5.0
SERIAL_RV_WAIT_S = 0.5
#: Client bound of one burst in the scripted runs (> MOCK_RV_WAIT_S).
MOCK_CLIENT_TIMEOUT_S = 10.0


class World:
    """Upstream-correct kubectl answers (EndpointSlices only, never legacy
    Endpoints, unless a mutation says so); `mutate` breaks exactly one thing."""

    def __init__(self, mode: str, mutate: str = "", slot: str = "1.37") -> None:
        self.mode, self.m, self.slot = mode, mutate, slot
        self.cur_as: str | None = None
        self.as_calls: list[tuple[str, ...]] = []
        self.get_calls: list[tuple[str, ...]] = []
        body = lambda p: pf.expected_body(mode, p)  # noqa: E731
        big = pf.big_blob()
        self.b8080 = tl.HttpBackend({"/": (200, b"wrong\n" if mutate == "wrong-body" else body(8080))})
        self.b8081 = tl.HttpBackend({"/": (502 if mutate == "8081-502" else 200, body(8081))})
        # The single-port `pod/web :8080` forward (concurrent streams, bulk): real: busybox httpd
        # with the rendezvous CGI; fake: the fake runtime's streaming echo.
        self.bsingle = tl.HttpBackend({"/big.bin": (200, big[:-7] if mutate == "big-truncated" else big)},
                                      rendezvous_wait_s=SERIAL_RV_WAIT_S if mutate == "serialized" else MOCK_RV_WAIT_S,
                                      serialize=mutate == "serialized")  # fmt: skip
        self.echo = tl.EchoBackend(truncate=5 if mutate == "echo-truncated" else 0, serialize=mutate == "serialized")
        dbody = body(8080) if mutate == "deploy-wrong-body" else pf.expected_deploy_bodies(mode, [DEPLOY_POD])[0]
        self.bdeploy = tl.HttpBackend({"/": (200, dbody)})
        pods = {f"/api/v1/namespaces/{pf.NS}/pods/web:{p}/proxy/": (200, body(p)) for p in (8080, 8081)}
        svcs = {f"/api/v1/namespaces/{pf.NS}/services/web:{sp}/proxy/": (200, body(tp)) for sp, tp in pf.SERVICE_PORTS.items()}
        if mutate == "svc-wrong-port":
            svcs[f"/api/v1/namespaces/{pf.NS}/services/web:81/proxy/"] = (200, body(8080))
        self.routes = {
            f"/api/v1/nodes/{NODE}/proxy/healthz": (500 if mutate == "healthz-500" else 200, b"ok"),
            f"/api/v1/namespaces/{pf.NS}/pods/nope:8080/proxy/": (200 if mutate == "missing-200" else 404, b"x"),
            **pods, **svcs,
        }  # fmt: skip
        self.proxy = tl.HttpBackend(self.routes)

    def close(self) -> None:
        for b in (self.b8080, self.b8081, self.bsingle, self.bdeploy, self.proxy):
            b.close()
        self.echo.close()

    def endpointslices(self) -> dict[str, Any]:
        if self.m == "slice-legacy-only":
            return {"apiVersion": "v1", "kind": "List", "items": []}
        if self.m == "slice-split-unready":  # R3 P1-7: ready slice (8080 only) + unready slice (8081 only)
            return {"apiVersion": "v1", "kind": "List", "items": [{
                "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
                "metadata": {"name": f"web-{n}", "namespace": pf.NS, "labels": {"kubernetes.io/service-name": "web"}},
                "endpoints": [{"addresses": [addr], "conditions": {"ready": ready}}],
                "ports": [{"name": pn, "port": port, "protocol": "TCP"}],
            } for n, addr, ready, pn, port in (("a1", "10.244.0.5", True, "a", 8080), ("b1", "10.244.0.6", False, "b", 8081))]}  # fmt: skip
        ports = [{"name": "a", "port": 8080, "protocol": "TCP"}]
        if self.m != "slice-missing-port":
            ports.append({"name": "b", "port": 8081, "protocol": "TCP"})
        return {"apiVersion": "v1", "kind": "List", "items": [{
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": "web-7xk2p", "namespace": pf.NS, "labels": {"kubernetes.io/service-name": "web"}},
            "endpoints": [{"addresses": ["10.244.0.5"], "conditions": {"ready": self.m != "slice-not-ready"}}],
            "ports": ports,
        }]}  # fmt: skip

    def respond(self, args: tuple[str, ...], t: str | None, stdin: bytes | None) -> tuple[int, str | bytes, str]:
        self.cur_as, args = tl.split_as(args)
        if self.cur_as:
            self.as_calls.append(args)
        if args[0] == "get":
            self.get_calls.append(args)
        if args[0] == "apply" or args[:2] == ("get", "serviceaccount"):
            return 0, "", ""
        if args[:2] == ("auth", "can-i"):
            return (0, "yes\n", "") if args[2] == "create" else (1, "no\n", "")
        if args[:2] == ("get", "pod"):
            return 0, json.dumps({"status": {"phase": "Running", "containerStatuses": [{"name": "http", "restartCount": 0, "state": {"running": {}}}]}}), ""
        if args[:2] == ("get", "pods") and f"app={pf.DEPLOY}" in args:
            items = [] if self.m == "deploy-no-pods" else [{"metadata": {"name": DEPLOY_POD}, "status": {
                "phase": "Running", "containerStatuses": [{"name": "http", "restartCount": 0, "state": {"running": {}}}]}}]  # fmt: skip
            return 0, json.dumps({"kind": "List", "items": items}), ""
        if args[:2] == ("get", "endpointslices.discovery.k8s.io"):
            return 0, json.dumps(self.endpointslices()), ""
        if args[:2] == ("get", "endpoints") and self.m == "slice-legacy-only":
            return 0, json.dumps({"subsets": [{"addresses": [{"ip": "10.244.0.5"}]}]}), ""
        if args[0] == "port-forward":
            return 1, "", 'Error from server (NotFound): pods "nope" not found\n'
        if args[:2] == ("get", "--raw"):
            path = args[2]
            if path == "/api/v1":
                return 0, json.dumps(discovery("pods/portforward" if self.m == "no-portforward" else "")), ""
            if self.m == "raw-missing-ok" and "nope" in path:
                return 0, "", ""
            status, body = self.routes.get(path, (404, b""))
            if status != 200:
                return 1, "", f"Error from server (NotFound): the server could not find the requested resource ({status})\n"
            return 0, body, ""
        return 1, "", f"unexpected {args}"

    def klog(self, args: tuple[str, ...], t: str | None, fallback_mutation: str) -> str:
        """kubectl -v=8 of ONE port-forward connection."""
        if "-v=8" not in args:
            return ""
        if t == "spdy" and self.slot in rk.SPDY_OPT_OUT_REMOVED and self.m == "opt-out-honored":
            return tl.KLOG_SPDY_PF
        if self.cur_as == rk.SPDY_FALLBACK_USER:
            if self.m == "fallback-not-rejected":
                return tl.klog_pf("websocket")
            return tl.klog_pf_forced_fallback(rejected=self.m != "fallback-no-403")
        if t == "spdy" and self.slot in rk.SPDY_OPT_OUT_REMOVED:  # admin on v1.38: WebSocket first, then fallback
            return tl.KLOG_WS_PF + tl.KLOG_SPDY_PF
        return tl.klog_pf(t, fallback=t == "websocket" and self.m == fallback_mutation)

    def bg(self, args: tuple[str, ...], t: str | None) -> tl.FakeBg:
        self.cur_as, args = tl.split_as(args)
        if self.cur_as:
            self.as_calls.append(args)
        if args[0] == "proxy":
            return tl.FakeBg(f"Starting to serve on 127.0.0.1:{self.proxy.port}\n")
        ports = [a for a in args if a.startswith(":")]
        target = next(a for a in args if a.startswith(("pod/", "svc/", "deployment/")))
        if target == "svc/web":
            # Real kubectl resolves the Service port to the pod's targetPort and prints it.
            remote = 80 if self.m == "svc-forward-unmapped" else pf.SERVICE_PORTS[80]
            port = self.b8080.port
            return tl.FakeBg(f"Forwarding from 127.0.0.1:{port} -> {remote}\nForwarding from [::1]:{port} -> {remote}\n", self.klog(args, t, "svc-fallback"))
        if target == f"deployment/{pf.DEPLOY}":
            return tl.FakeBg(f"Forwarding from 127.0.0.1:{self.bdeploy.port} -> 8080\n", self.klog(args, t, "deploy-fallback"))
        if ports == [":8080", ":8081"]:
            return tl.FakeBg(
                f"Forwarding from 127.0.0.1:{self.b8080.port} -> 8080\nForwarding from [::1]:{self.b8080.port} -> 8080\n"
                f"Forwarding from 127.0.0.1:{self.b8081.port} -> 8081\n",
                self.klog(args, t, "pf-fallback"),
                alive=self.m != "pf-dies",
            )
        local = self.bsingle.port if self.mode == rk.MODE_REAL else self.echo.port
        return tl.FakeBg(f"Forwarding from 127.0.0.1:{local} -> 8080\n", self.klog(args, t, "single-fallback"), complete=self.m != "pf-incomplete")

    def handler(self, conn: Any, method: str, path: str, hdrs: dict[str, list[str]]) -> None:
        if method == "POST":
            return tl.spdy_handler(status=403 if self.m == "spdy-403" else 101, protocol="portforward.k8s.io")(conn, method, path, hdrs)
        proto = "portforward.k8s.io" if self.m == "ws-pf-proto" else "SPDY/3.1+portforward.k8s.io"
        return tl.ws_handshake_handler(proto)(conn, method, path, hdrs)


PF_ROWS = ("pf-pod", "pf-concurrent-streams", "pf-bulk", "pf-service", "pf-deployment")


@unittest.skipUnless(tl.have_openssl(), "openssl CLI needed for the mock mTLS server")
class ScriptedSuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = pathlib.Path(tempfile.mkdtemp(prefix="rk-pf-unit-"))
        cls.pki = tl.make_pki(cls.tmp / "pki")

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, True)

    def patches(self, client_timeout: float = MOCK_CLIENT_TIMEOUT_S) -> contextlib.ExitStack:
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(pf, "RENDEZVOUS_CLIENT_TIMEOUT_S", client_timeout))
        stack.enter_context(mock.patch.object(pf, "ENDPOINTSLICE_TIMEOUT_S", 0.3))
        stack.enter_context(mock.patch.object(pf, "DEPLOY_POD_TIMEOUT_S", 0.3))
        return stack

    def run_suite(self, mode: str, mutate: str = "", slot: str = "1.37", world_out: list | None = None) -> dict[str, str]:
        run = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        world = World(mode, mutate, slot)
        if world_out is not None:
            world_out.append(world)
        self.addCleanup(world.close)
        srv = tl.MockServer(world.handler, self.pki)
        self.addCleanup(srv.close)
        ctx = rk.Context(mode, run, run / "data", NODE, "img", time.time())
        ctx.endpoint = srv.endpoint(self.pki)
        suite = pf.PfSuite(ctx)
        k = tl.ScriptedKubectl(world.respond, world.bg, slot=slot, home=run)
        g = rk.Gate(pf.GATE, mode)
        # A serializing responder is expected to time out: don't wait the full bound for it.
        with contextlib.redirect_stdout(io.StringIO()), self.patches(3.0 if mutate == "serialized" else MOCK_CLIENT_TIMEOUT_S):
            suite.setup(k)
            suite.run_slot(k, g)
            suite.run_once(g)
        return {r.name: r.status for r in g.results}

    def test_fake_all_pass(self) -> None:
        res = self.run_suite(rk.MODE_FAKE)
        nv = sorted(n for n, s in res.items() if s == rk.NOT_VERIFIED)
        self.assertEqual(nv, [f"[1.37/{t}] proxy-pods-services" for t in sorted(rk.TRANSPORTS)])
        self.assertEqual({s for n, s in res.items() if n not in nv}, {rk.PASS}, res)
        self.assertEqual(len(res), 1 + 2 * len(pf.REQUIREMENTS) + 2)

    def test_real_all_pass(self) -> None:
        res = self.run_suite(rk.MODE_REAL)
        self.assertEqual(set(res.values()), {rk.PASS}, res)

    def test_setup_waits_for_endpointslice_not_legacy_endpoints(self) -> None:
        """R2 P1-1: the mock serves ONLY EndpointSlices (legacy `get endpoints`
        is an error) and real-mode setup succeeds; an unready / incomplete /
        missing slice fails setup even when legacy Endpoints are ready."""
        worlds: list[World] = []
        res = self.run_suite(rk.MODE_REAL, world_out=worlds)
        self.assertEqual(set(res.values()), {rk.PASS}, res)
        gets = [a[:2] for a in worlds[0].get_calls]
        self.assertIn(("get", "endpointslices.discovery.k8s.io"), gets)
        self.assertNotIn(("get", "endpoints"), gets)
        for mutate in ("slice-not-ready", "slice-missing-port", "slice-legacy-only", "slice-split-unready"):
            with self.subTest(mutate=mutate):
                world = World(rk.MODE_REAL, mutate)
                self.addCleanup(world.close)
                run = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
                k = tl.ScriptedKubectl(world.respond, world.bg, home=run)
                suite = pf.PfSuite(rk.Context(rk.MODE_REAL, run, run / "data", NODE, "img", time.time()))
                with contextlib.redirect_stdout(io.StringIO()), self.patches(), self.assertRaisesRegex(rk.GateError, "EndpointSlice"):
                    suite.setup(k)

    def test_rows_match_required_inventory(self) -> None:
        """P1-1: the recorded rows are exactly the declared inventory (no N/A anywhere)."""
        for mode, slot in ((rk.MODE_FAKE, "1.37"), (rk.MODE_REAL, "1.37"), (rk.MODE_REAL, "1.38")):
            res = self.run_suite(mode, slot=slot)
            req = pf.PfSuite.required_rows([slot])
            self.assertEqual(set(res) | {"setup"}, set(req), (mode, slot))
            results = [rk.CheckResult(n, st, "") for n, st in res.items()] + [rk.CheckResult("setup", rk.PASS, "")]
            self.assertEqual(rk.inventory_errors(results, req), [], (mode, slot))
        req = pf.PfSuite.required_rows(["1.36", "1.37", "1.38"])
        self.assertFalse([n for n, v in req.items() if rk.NOT_APPLICABLE in v], "no row may be N/A (R2 P1-4)")
        for row in ("pf-deployment", "pf-concurrent-streams"):
            for slot in ("1.36", "1.37", "1.38"):
                for t in rk.TRANSPORTS:
                    self.assertEqual(req[f"[{slot}/{t}] {row}"], rk.ROW_PASS)

    def test_every_forward_is_verbose(self) -> None:
        """P1-2: every port-forward connection carries its own -v=8 evidence."""
        world = World(rk.MODE_FAKE)
        self.addCleanup(world.close)
        seen: list[tuple[str, ...]] = []
        orig = world.bg

        def spy(args: tuple[str, ...], t: str | None) -> tl.FakeBg:
            seen.append(args)
            return orig(args, t)

        world.bg = spy  # type: ignore[method-assign]
        run = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        ctx = rk.Context(rk.MODE_FAKE, run, run / "data", NODE, "img", time.time())
        k = tl.ScriptedKubectl(world.respond, world.bg, home=run)
        with contextlib.redirect_stdout(io.StringIO()), self.patches():
            pf.PfSuite(ctx).run_slot(k, rk.Gate(pf.GATE, rk.MODE_FAKE))
        forwards = [a for a in seen if a[0] == "port-forward"]
        self.assertEqual(len(forwards), 2 * len(PF_ROWS))  # pod, concurrent, bulk, service, deployment x 2 transports
        self.assertTrue(all("-v=8" in a for a in forwards), forwards)
        self.assertEqual(sum(1 for a in forwards if f"deployment/{pf.DEPLOY}" in a), 2)

    def test_kubectl_without_spdy_opt_out(self) -> None:
        """R2 P1-4: kubectl v1.38's SPDY leg runs every row with real payloads
        through the forced create-only RBAC fallback (never N/A)."""
        worlds: list[World] = []
        res = self.run_suite(rk.MODE_REAL, slot="1.38", world_out=worlds)
        self.assertEqual(res.pop("[1.38/spdy] spdy-opt-out-removed"), rk.PASS)
        self.assertEqual(set(res.values()), {rk.PASS}, res)
        self.assertEqual(len([n for n in res if n.startswith("[1.38/spdy] ")]), len(pf.REQUIREMENTS))
        self.assertEqual({a[0] for a in worlds[0].as_calls}, {"port-forward"}, worlds[0].as_calls)
        res = self.run_suite(rk.MODE_REAL, "opt-out-honored", slot="1.38")
        self.assertEqual(res["[1.38/spdy] spdy-opt-out-removed"], rk.FAIL)

    def test_forced_spdy_fallback_must_be_exercised(self) -> None:
        for mutate in ("fallback-not-rejected", "fallback-no-403"):
            with self.subTest(mutate=mutate):
                res = self.run_suite(rk.MODE_REAL, mutate, slot="1.38")
                failed = sorted(n for n, st in res.items() if st == rk.FAIL)
                self.assertEqual(failed, sorted(f"[1.38/spdy] {n}" for n in PF_ROWS), res)

    def test_incomplete_port_forward_capture_fails(self) -> None:
        """R4 P1-8: `BgProc.stop()` recorded `capture_complete=False` for the
        single-port forwards: every row judging such a transcript FAILS."""
        res = self.run_suite(rk.MODE_FAKE, "pf-incomplete")
        failed = {n for n, st in res.items() if st == rk.FAIL}
        self.assertTrue(failed, res)
        self.assertTrue({f"[1.37/{t}] {r}" for t in rk.TRANSPORTS for r in ("pf-concurrent-streams", "pf-bulk")} <= failed, res)

    def test_each_mutation_fails_its_requirement(self) -> None:
        cases: dict[str, tuple[str, str, set[str] | None]] = {
            "wrong-body": ("[1.37/websocket] pf-pod", rk.MODE_FAKE, None),
            "8081-502": ("[1.37/spdy] pf-pod", rk.MODE_FAKE, None),
            "pf-dies": ("[1.37/spdy] pf-pod", rk.MODE_FAKE, None),
            # P1-2: only the forward that fell back fails
            "pf-fallback": ("[1.37/websocket] pf-pod", rk.MODE_FAKE, {"[1.37/websocket] pf-pod"}),
            "single-fallback": ("[1.37/websocket] pf-bulk", rk.MODE_FAKE, {"[1.37/websocket] pf-bulk", "[1.37/websocket] pf-concurrent-streams"}),
            "svc-fallback": ("[1.37/websocket] pf-service", rk.MODE_REAL, {"[1.37/websocket] pf-service"}),
            "deploy-fallback": ("[1.37/websocket] pf-deployment", rk.MODE_REAL, {"[1.37/websocket] pf-deployment"}),
            "svc-forward-unmapped": ("[1.37/spdy] pf-service", rk.MODE_REAL, None),
            "big-truncated": ("[1.37/websocket] pf-bulk", rk.MODE_REAL, None),
            "echo-truncated": ("[1.37/spdy] pf-bulk", rk.MODE_FAKE, None),
            # R2 P1-3: a serializing responder fails the concurrent-streams row (both modes)
            "serialized": ("[1.37/websocket] pf-concurrent-streams", rk.MODE_REAL, None),
            # R2 P1-2: Deployment forwarding broken
            "deploy-wrong-body": ("[1.37/spdy] pf-deployment", rk.MODE_REAL, None),
            "deploy-no-pods": ("[1.37/websocket] pf-deployment", rk.MODE_FAKE, None),
            "healthz-500": ("[1.37/websocket] proxy-nodes", rk.MODE_FAKE, None),
            "missing-200": ("[1.37/spdy] proxy-nodes", rk.MODE_FAKE, None),
            "raw-missing-ok": ("[1.37/websocket] proxy-nodes", rk.MODE_FAKE, None),
            "svc-wrong-port": ("[1.37/websocket] proxy-pods-services", rk.MODE_REAL, None),
            "no-portforward": ("[1.37] discovery", rk.MODE_FAKE, None),
            "ws-pf-proto": ("upgrade-probe-websocket-portforward", rk.MODE_FAKE, None),
            "spdy-403": ("upgrade-probe-spdy-portforward", rk.MODE_FAKE, None),
        }
        for mutate, (req, mode, only) in cases.items():
            with self.subTest(mutate=mutate):
                res = self.run_suite(mode, mutate)
                self.assertEqual(res[req], rk.FAIL, (mutate, res))
                if only is not None:
                    self.assertEqual({n for n, st in res.items() if st == rk.FAIL}, only, (mutate, res))
        for mode in (rk.MODE_FAKE, rk.MODE_REAL):
            with self.subTest(mutate="serialized", mode=mode):
                res = self.run_suite(mode, "serialized")
                failed = {n for n, st in res.items() if st == rk.FAIL}
                self.assertEqual(failed, {f"[1.37/{t}] pf-concurrent-streams" for t in rk.TRANSPORTS}, res)


if __name__ == "__main__":
    unittest.main()
