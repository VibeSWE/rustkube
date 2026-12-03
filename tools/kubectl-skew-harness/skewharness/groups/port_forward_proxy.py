from __future__ import annotations

from ..dsl import (
    NODES,
    bg_start,
    bg_stop,
    bg_wait,
    cap_jp,
    cap_re,
    cm,
    deployment,
    err_has,
    has,
    http,
    jp,
    k,
    lines_eq,
    pending_pod,
    py,
)
from ..podio import local_get

SPDY = {"KUBECTL_PORT_FORWARD_WEBSOCKETS": "false"}
SPDY_MAX_MINOR = 37  # kubectl 1.38 always port-forwards over WebSocket
FWD = r"Forwarding from 127\.0\.0\.1:(\d+) ->"


def _agnhost() -> dict:
    d = deployment("pf", image="${img_agnhost}", replicas=1)
    c = d["spec"]["template"]["spec"]["containers"][0]
    c["args"] = ["netexec", "--http-port=8080"]
    c["readinessProbe"] = {"httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 1}
    return d


def _forward(name: str, target: str, port: str, env: dict | None = None, transport: str = "websocket") -> list:
    """kubectl >= 1.31 port-forwards over WebSocket (SPDY tunnelled in WebSocket,
    ``SPDY/3.1+portforward.k8s.io``) and silently falls back to SPDY; the forward
    runs with -v=8 and the stop step asserts what was negotiated. kubectl 1.38
    ignores the SPDY opt-out, so a forced-SPDY forward runs with kubectl <= 1.37."""
    mm = {"max_minor": SPDY_MAX_MINOR} if transport == "spdy" else {}
    return [
        bg_start(f"pf-{name}", "port-forward", target, port, env=env or {}, requires=NODES, **mm, transport=transport),
        bg_wait(f"pf-{name}-ready", f"pf-{name}", until=lambda t: "Forwarding from 127.0.0.1" in t, timeout=30, requires=NODES, **mm,
                capture={f"port_{name.replace('-', '_')}": cap_re(FWD)}),
        py(f"pf-{name}-get", local_get(f"port_{name.replace('-', '_')}", "/hostname", n=8), requires=NODES, **mm, parse="json",
           checks=[jp("ok", 8), jp("distinct", ['[200, "${pod}"]'])]),
        bg_stop(f"pf-{name}-stop", f"pf-{name}", requires=NODES, **mm, compare="none", transport=transport),
    ]


def steps():
    return [
        # kubectl proxy reaches the API with the kubeconfig's credentials (no nodes needed).
        k("mk-cm", "create", "-f", "-", stdin=cm("pc", {"via": "proxy"}, labels={"p": "yes"})),
        bg_start("proxy", "proxy", "--port=0"),
        bg_wait("proxy-ready", "proxy", until=lambda t: "Starting to serve on" in t, capture={"proxy_port": cap_re(r"Starting to serve on 127\.0\.0\.1:(\d+)")}),
        py("proxy-get-cm", local_get("proxy_port", "/api/v1/namespaces/${ns}/configmaps/pc"), parse="json",
           filter=lambda d: {"requests": d["requests"], "ok": d["ok"]}, checks=[jp("ok", 1)]),
        py("proxy-get-version", local_get("proxy_port", "/version"), parse="json", filter=lambda d: {"ok": d["ok"]}, checks=[jp("ok", 1)]),
        py("proxy-reject-exec", local_get("proxy_port", "/api/v1/namespaces/${ns}/pods/x/exec"), parse="json", rc=1,
           checks=[jp("distinct", ['[0, "HTTPError"]'])]),
        bg_stop("proxy-stop", "proxy", compare="none"),
        k("mk-pending", "create", "-f", "-", stdin=pending_pod("pf-pending")),
        k("port-forward-pending", "port-forward", "pod/pf-pending", ":8080", "--pod-running-timeout=2s", rc=1, timeout=30),
        k("port-forward-not-found", "port-forward", "pod/nope", ":8080", rc=1, checks=[err_has('pods "nope" not found')]),
        # Full cluster: agnhost netexec behind a Service.
        k("mk-deploy", "create", "-f", "-", stdin=_agnhost(), requires=NODES),
        k("mk-svc", "expose", "deployment", "pf", "--port=80", "--target-port=8080", requires=NODES, checks=[has("service/pf exposed")]),
        k("pf-rollout", "rollout", "status", "deployment/pf", "--timeout=180s", requires=NODES, timeout=190, compare="rc"),
        k("pf-pod", "get", "pods", "-l", "app=pf", "-o", "json", parse="json", requires=NODES, compare="rc",
          capture={"pod": cap_jp("items[0].metadata.name")}),
        *_forward("pod-ws", "pod/${pod}", ":8080"),
        *_forward("pod-spdy", "pod/${pod}", ":8080", env=SPDY, transport="spdy"),
        *_forward("svc", "service/pf", ":80"),
        *_forward("deploy", "deployment/pf", ":8080"),
        # API server proxy subresources.
        http("services-proxy", "/api/v1/namespaces/${ns}/services/pf:80/proxy/hostname", parse="json", requires=NODES,
             checks=[jp("status", 200), jp("body", "${pod}")]),
        http("pods-proxy", "/api/v1/namespaces/${ns}/pods/${pod}:8080/proxy/hostname", parse="json", requires=NODES,
             checks=[jp("status", 200), jp("body", "${pod}")]),
        k("raw-services-proxy", "get", "--raw", "/api/v1/namespaces/${ns}/services/pf:80/proxy/hostname", requires=NODES, checks=[lines_eq("${pod}")]),
    ]
