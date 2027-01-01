"""Compare API behavior on two disposable, loopback-only API servers."""
import http.client
import json
import math
import ssl
import statistics
import sys
import time
from urllib.parse import urlencode
from pathlib import Path


class Client:
    def __init__(self, pki, port):
        ctx = ssl.create_default_context(cafile=str(pki / "ca.crt"))
        ctx.load_cert_chain(pki / "admin.crt", pki / "admin.key")
        self.conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=30)

    def call(self, method, path, data=None, content="application/json"):
        self.conn.request(method, path, None if data is None else json.dumps(data),
                          {"Content-Type": content, "Accept": "application/json"})
        response = self.conn.getresponse()
        return response.status, json.loads(response.read())


def project(code, obj):
    fields = ("kind", "apiVersion", "reason", "data", "immutable", "type")
    return {"status": code, **{k: obj[k] for k in fields if k in obj},
            "labels": obj.get("metadata", {}).get("labels"),
            "causes": sorted((c.get("field"), c.get("reason"))
                             for c in obj.get("details", {}).get("causes", []))}


def cases(client):
    out = {}
    root = "/api/v1/namespaces/default/configmaps"
    path = root + "/check"
    body = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "check"},
            "data": {"key": "old"}}

    def check(label, expected, *args):
        code, obj = client.call(*args)
        out[label] = project(code, obj)
        if code != expected:
            out[label]["expected"] = expected
        return obj

    group = check("authentication discovery", 200, "GET", "/apis/authentication.k8s.io")
    out["authentication discovery"]["versions"] = sorted(v["version"] for v in group["versions"])
    ssr = check("self subject review", 201, "POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"})
    out["self subject review"]["user"] = ssr.get("status", {}).get("userInfo", {}).get("username")
    access = check("authorization", 201, "POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                   {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                    "spec": {"resourceAttributes": {"verb": "get", "resource": "configmaps",
                                                    "namespace": "default"}}})
    out["authorization"]["allowed"] = access.get("status", {}).get("allowed")
    check("immutable", 201, "POST", root,
          {**body, "metadata": {"name": "fixed"}, "immutable": True})
    check("immutable change", 422, "PATCH", root + "/fixed", {"data": {"key": "new"}},
          "application/merge-patch+json")
    check("delete immutable", 200, "DELETE", root + "/fixed")
    check("dry-run", 201, "POST", root + "?dryRun=All", body)
    check("dry-run absent", 404, "GET", path)
    check("invalid key", 422, "POST", root, {**body, "data": {"bad/key": "value"}})
    created = check("create", 201, "POST", root, body)
    check("duplicate", 409, "POST", root, body)
    check("merge patch", 200, "PATCH", path, {"data": {"key": "new"}}, "application/merge-patch+json")
    check("stale version", 409, "PUT", path, created)
    for manager, value, expected in (("one", "a", 200), ("two", "b", 409)):
        check("apply " + manager, expected, "PATCH", path + "?fieldManager=" + manager,
              {"apiVersion": "v1", "kind": "ConfigMap",
                             "metadata": {"name": "check", "labels": {"owner": value}}},
              "application/apply-patch+yaml")
    check("read", 200, "GET", path)
    check("delete", 200, "DELETE", path)
    check("gone", 404, "GET", path)
    query = root + "?labelSelector=group%3Dpaired"
    rv = check("list baseline", 200, "GET", query)["metadata"]["resourceVersion"]
    for name in ("east", "west"):
        check("create " + name, 201, "POST", root,
              {**body, "metadata": {"name": name, "labels": {"group": "paired"}}})
    cursor = ""
    for i in range(2):
        label = f"page {i + 1}"
        page = check(label, 200, "GET", query + "&limit=1" +
                     ("&" + urlencode({"continue": cursor}) if cursor else ""))
        cursor = page["metadata"].get("continue", "")
        out[label].update(names=[item["metadata"]["name"] for item in page["items"]],
                          more=bool(cursor))
    for name in ("east", "west"):
        check("delete " + name, 200, "DELETE", root + "/" + name)
    client.conn.request("GET", query + "&" + urlencode(
        {"watch": "true", "resourceVersion": rv, "timeoutSeconds": 3}))
    response = client.conn.getresponse()
    events = [json.loads(line) for line in response if line.strip()]
    observed = [(e["type"], e["object"].get("metadata", {}).get("name")) for e in events]
    out["watch replay"] = {"status": response.status, "events": observed}
    if response.status != 200 or observed != [(action, name) for action in ("ADDED", "DELETED")
                                              for name in ("east", "west")]:
        out["watch replay"]["expected"] = "two additions followed by two deletions"
    return out


def measure(clients, count=100):
    result = {}
    for method, path in [("GET", "/api/v1/namespaces/default"),
                         ("GET", "/api/v1/namespaces/default/configmaps"),
                         ("POST", "/api/v1/namespaces/default/configmaps")]:
        samples = {k: [] for k in clients}
        for i in range(count + 5):
            for k in list(clients)[::1 if i % 2 else -1]:
                payload = {"metadata": {"name": f"bench-{i}"}} if method == "POST" else None
                start = time.perf_counter_ns()
                code, _ = clients[k].call(method, path, payload)
                duration = (time.perf_counter_ns() - start) / 1e6
                if code != (201 if payload else 200):
                    raise RuntimeError((method, path, k, code))
                if i >= 5:
                    samples[k].append(duration)
        result[method + " " + path] = {
            k: {"n": count, "median_ms": statistics.median(v),
                "p95_ms": sorted(v)[math.ceil(.95 * count) - 1],
                "p99_ms": sorted(v)[math.ceil(.99 * count) - 1]} for k, v in samples.items()}
    return result


def main():
    clients = {k: Client(Path(sys.argv[1]), p) for k, p in [("upstream", 26443), ("rustkube", 26444)]}
    a, b = (cases(client) for client in clients.values())
    gaps = [k for k in a if a[k] != b[k] or "expected" in a[k]]
    report = {"upstream": a, "rustkube": b, "gaps": gaps, "latency": measure(clients)}
    Path(sys.argv[2]).write_text(json.dumps(report, indent=2))
    print("cases", len(a), "gaps", gaps)
    return bool(gaps)


if __name__ == "__main__":
    sys.exit(main())
