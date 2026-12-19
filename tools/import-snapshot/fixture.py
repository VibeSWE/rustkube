"""Synthetic K3s-format cluster snapshots for the `tool-import-snapshot` gate.

Everything here is generated from code: 28 CustomResourceDefinitions (v1 /
v1beta1 / v1alpha1 multi-version with storage on old and new versions,
structural schemas with nested objects, arrays, enums, int-or-string,
preserve-unknown-fields and CEL rules, status and scale subresources,
printer columns, cluster and namespaced scope), their custom resources (with
update history, deletions, owner references and objects stored at older
versions), and core / apps / networking / rbac / scheduling / coordination / flow control
objects. One write history is rendered three ways:

* an etcd v3 snapshot (bbolt pages, `key` + inline `meta` buckets, revision
  keys with tombstones, mvccpb.KeyValue values, etcdctl's SHA-256 trailer);
* a K3s kine SQLite `state.db` written by the real `sqlite3` library in WAL
  mode, copied while its last transactions are still only in `state.db-wal`;
* a JSON bundle (`kubectl get -o json` List of the final objects).

Built-in Namespaces, ConfigMaps, Secrets and ServiceAccounts are stored as
Kubernetes protobuf envelopes (`k8s\\0`), exactly as kube-apiserver / K3s
store them; everything else as JSON (`--storage-media-type=application/json`).

No real cluster data is read; nothing here depends on the RustKube binaries.
"""

from __future__ import annotations

import calendar
import copy
import hashlib
import json
import shutil
import sqlite3
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

INITIAL_REVISION = 1_000_000_000_000
COMPACTED = 5
PAGE = 4096
CREATED = "2026-01-02T03:04:05Z"
NAMESPACES = ("team-a", "team-b")
KINDS = (
    "Widget", "Gadget", "Sprocket", "Gizmo", "Doohickey", "Contraption", "Apparatus",
    "Mechanism", "Device", "Instrument", "Appliance", "Implement", "Utensil", "Fixture",
    "Component", "Module", "Assembly", "Unit", "Element", "Fragment", "Segment", "Portion",
    "Specimen", "Artifact", "Relic", "Token", "Emblem", "Beacon",
)
GROUPS = ("alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta")
CRD_COUNT = 28
# The kubectl resource of the imported CRD definitions themselves.
CRD_RESOURCE = "customresourcedefinitions.apiextensions.k8s.io"


class FixtureError(Exception):
    """A generated fixture violates its own invariants."""


def check(cond: object, msg: str) -> None:
    if not cond:
        raise FixtureError(msg)


def uid(n: int) -> str:
    return f"0f0e0d0c-{n // 65536 % 65536:04x}-4{n % 4096:03x}-8000-{n:012x}"


# --------------------------------------------------------------------------- CRDs


@dataclass
class CrdSpec:
    index: int
    group: str
    kind: str
    plural: str
    namespaced: bool
    versions: list[dict[str, Any]]
    storage: str
    status: bool
    scale: bool
    selector: bool
    cel: bool
    preserve: bool
    int_or_string: bool
    columns: bool

    @property
    def name(self) -> str:
        return f"{self.plural}.{self.group}"

    @property
    def served(self) -> list[str]:
        return [v["name"] for v in self.versions if v["served"]]

    @property
    def preferred(self) -> str:
        order = {"v1": 0, "v1beta1": 1, "v1alpha1": 2}
        return sorted(self.served, key=lambda v: order[v])[0]


def schema_for(c: CrdSpec) -> dict[str, Any]:
    spec_props: dict[str, Any] = {
        "replicas": {"type": "integer", "minimum": 0},
        "size": {"type": "integer", "minimum": 0, "maximum": 1000},
        "color": {"type": "string", "enum": ["red", "green", "blue"]},
        "tags": {"type": "array", "items": {"type": "string"}},
        "nested": {
            "type": "object",
            "properties": {
                "level": {"type": "integer"},
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {"key": {"type": "string"}, "weight": {"type": "number"}},
                        "required": ["key"],
                    },
                },
            },
        },
    }
    if c.preserve:
        spec_props["config"] = {"type": "object", "x-kubernetes-preserve-unknown-fields": True}
    if c.int_or_string:
        spec_props["port"] = {"x-kubernetes-int-or-string": True}
    spec: dict[str, Any] = {"type": "object", "properties": spec_props, "required": ["color"]}
    if c.cel:
        spec["x-kubernetes-validations"] = [
            {"rule": "!has(self.size) || self.size <= 1000", "message": "size too large"}
        ]
    status = {
        "type": "object",
        "properties": {
            "phase": {"type": "string"},
            "replicas": {"type": "integer"},
            "selector": {"type": "string"},
            "observedGeneration": {"type": "integer"},
            "conditions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string"},
                        "status": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                },
            },
        },
    }
    return {"type": "object", "properties": {"spec": spec, "status": status}}


def crd_specs() -> list[CrdSpec]:
    out = []
    for i, kind in enumerate(KINDS):
        group = f"{GROUPS[i % len(GROUPS)]}.import.rk.test"
        shape = i % 3
        if shape == 0:  # v1beta1 (deprecated) + v1 storage
            versions = [
                {"name": "v1beta1", "served": True, "storage": False, "deprecated": i % 2 == 0},
                {"name": "v1", "served": True, "storage": True},
            ]
        elif shape == 1:  # single v1
            versions = [{"name": "v1", "served": True, "storage": True}]
        else:  # storage on the older v1beta1, v1alpha1 no longer served
            versions = [
                {"name": "v1alpha1", "served": False, "storage": False},
                {"name": "v1beta1", "served": True, "storage": True},
                {"name": "v1", "served": True, "storage": False},
            ]
        storage = next(v["name"] for v in versions if v["storage"])
        out.append(
            CrdSpec(
                index=i,
                group=group,
                kind=kind,
                plural=kind.lower() + "s",
                namespaced=i % 4 != 3,
                versions=versions,
                storage=storage,
                status=i % 5 != 4,
                scale=i % 4 == 0,
                selector=i % 8 == 0,
                cel=i % 9 == 0,
                preserve=i % 6 == 0,
                int_or_string=i % 7 == 0,
                columns=i % 2 == 0,
            )
        )
    return out


def crd_object(c: CrdSpec) -> dict[str, Any]:
    vers = []
    for v in c.versions:
        ver: dict[str, Any] = {
            "name": v["name"],
            "served": v["served"],
            "storage": v["storage"],
            "schema": {"openAPIV3Schema": schema_for(c)},
        }
        if v.get("deprecated"):
            ver["deprecated"] = True
            ver["deprecationWarning"] = f"{c.group}/{v['name']} {c.kind} is deprecated"
        subs: dict[str, Any] = {}
        if c.status:
            subs["status"] = {}
        if c.scale:
            scale = {"specReplicasPath": ".spec.replicas", "statusReplicasPath": ".status.replicas"}
            if c.selector:
                scale["labelSelectorPath"] = ".status.selector"
            subs["scale"] = scale
        if subs:
            ver["subresources"] = subs
        if c.columns:
            ver["additionalPrinterColumns"] = [
                {"name": "Color", "type": "string", "jsonPath": ".spec.color"},
                {"name": "Size", "type": "integer", "jsonPath": ".spec.size", "priority": 1},
                {"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"},
            ]
        vers.append(ver)
    names = {
        "plural": c.plural,
        "singular": c.kind.lower(),
        "kind": c.kind,
        "listKind": f"{c.kind}List",
        "shortNames": [f"ims{c.index:02d}"],
        "categories": ["imported"],
    }
    return {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {
            "name": c.name,
            "uid": uid(10_000 + c.index),
            "generation": 1,
            "creationTimestamp": CREATED,
            "labels": {"rk.test/import": "true", "rk.test/index": str(c.index)},
        },
        "spec": {
            "group": c.group,
            "names": names,
            "scope": "Namespaced" if c.namespaced else "Cluster",
            "versions": vers,
            "conversion": {"strategy": "None"},
        },
        "status": {
            "acceptedNames": names,
            "storedVersions": [c.storage],
            "conditions": [
                {"type": "NamesAccepted", "status": "True", "reason": "NoConflicts",
                 "message": "no conflicts found", "lastTransitionTime": CREATED},
                {"type": "Established", "status": "True", "reason": "InitialNamesAccepted",
                 "message": "the initial names have been accepted", "lastTransitionTime": CREATED},
            ],
        },
    }


# --------------------------------------------------------------------------- protobuf


def _varint(n: int) -> bytes:
    if n < 0:
        n += 1 << 64
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _tag(f: int, wt: int) -> bytes:
    return _varint((f << 3) | wt)


def _len(f: int, b: bytes) -> bytes:
    return _tag(f, 2) + _varint(len(b)) + b


def _str(f: int, s: str) -> bytes:
    return _len(f, s.encode()) if s else b""


def _int(f: int, n: int) -> bytes:
    return _tag(f, 0) + _varint(n) if n else b""


def _map(f: int, d: dict[str, Any]) -> bytes:
    out = b""
    for k in sorted(d):
        v = d[k]
        vb = v if isinstance(v, bytes) else str(v).encode()
        out += _len(f, _len(1, k.encode()) + _len(2, vb))
    return out


def _time(f: int, ts: str) -> bytes:
    secs = calendar.timegm(
        (int(ts[0:4]), int(ts[5:7]), int(ts[8:10]), int(ts[11:13]), int(ts[14:16]), int(ts[17:19]), 0, 0, 0)
    )
    return _len(f, _int(1, secs))


def pb_meta(m: dict[str, Any]) -> bytes:
    out = _str(1, m.get("name", "")) + _str(3, m.get("namespace", "")) + _str(5, m.get("uid", ""))
    out += _int(7, m.get("generation", 0))
    if m.get("creationTimestamp"):
        out += _time(8, m["creationTimestamp"])
    out += _map(11, m.get("labels", {})) + _map(12, m.get("annotations", {}))
    for f in m.get("finalizers", []):
        out += _str(14, f)
    return out


def pb_envelope(api_version: str, kind: str, raw: bytes) -> bytes:
    return b"k8s\x00" + _len(1, _str(1, api_version) + _str(2, kind)) + _len(2, raw)


def pb_encode(obj: dict[str, Any]) -> bytes:
    """Kubernetes storage protobuf of the few kinds the fixture stores that way."""
    kind = obj["kind"]
    meta = _len(1, pb_meta(obj["metadata"]))
    if kind == "ConfigMap":
        body = meta + _map(2, obj.get("data", {}))
    elif kind == "Secret":
        import base64

        data = {k: base64.b64decode(v) for k, v in obj.get("data", {}).items()}
        body = meta + _map(2, data) + _str(3, obj.get("type", ""))
    elif kind == "Namespace":
        spec = b"".join(_str(1, f) for f in obj.get("spec", {}).get("finalizers", []))
        body = meta + _len(2, spec) + _len(3, _str(1, obj.get("status", {}).get("phase", "")))
    elif kind == "ServiceAccount":
        body = meta
        if "automountServiceAccountToken" in obj:
            body += _tag(4, 0) + _varint(1 if obj["automountServiceAccountToken"] else 0)
    else:
        raise FixtureError(f"no protobuf encoder for {kind}")
    return pb_envelope(obj["apiVersion"], kind, body)


# --------------------------------------------------------------------------- history


@dataclass
class Event:
    rev: int
    key: str
    value: bytes | None  # None = delete
    lease: int = 0


@dataclass
class Expected:
    """One imported object the gate reads back through kubectl."""

    resource: str  # kubectl resource (`configmaps`, `widgets.alpha.import.rk.test`)
    namespace: str
    name: str
    obj: dict[str, Any]
    mod_rev: int
    rv_stable: bool  # no controller rewrites it after boot


@dataclass
class Fixture:
    crds: list[CrdSpec]
    events: list[Event] = field(default_factory=list)
    expected: dict[tuple[str, str, str], Expected] = field(default_factory=dict)
    deleted: list[tuple[str, str, str]] = field(default_factory=list)
    skipped_keys: list[str] = field(default_factory=list)
    reject_keys: list[str] = field(default_factory=list)
    gap_revs: list[int] = field(default_factory=list)
    service_ip: str = "10.96.0.50"
    node_port: int = 30123
    rev: int = 1

    def next_rev(self) -> int:
        self.rev += 1
        return self.rev

    def put(self, key: str, value: bytes, lease: int = 0) -> int:
        r = self.next_rev()
        self.events.append(Event(r, key, value, lease))
        return r

    def delete(self, key: str) -> int:
        r = self.next_rev()
        self.events.append(Event(r, key, None))
        return r

    @property
    def head(self) -> int:
        return self.rev

    def store_obj(self, key: str, resource: str, obj: dict[str, Any], pb: bool, rv_stable: bool = True) -> None:
        value = pb_encode(obj) if pb else json.dumps(obj, sort_keys=True).encode()
        rev = self.put(key, value)
        m = obj["metadata"]
        self.expected[(resource, m.get("namespace", ""), m["name"])] = Expected(
            resource, m.get("namespace", ""), m["name"], obj, rev, rv_stable
        )


def cr_key(c: CrdSpec, ns: str, name: str) -> str:
    return f"/registry/{c.group}/{c.plural}/{ns}/{name}" if c.namespaced else f"/registry/{c.group}/{c.plural}/{name}"


def cr_object(c: CrdSpec, ns: str, name: str, n: int, version: str, gen: int = 1) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "name": name,
        "uid": uid(20_000 + c.index * 10 + n),
        "generation": gen,
        "creationTimestamp": CREATED,
        "labels": {"app": "imported", "crd": str(c.index), "n": str(n)},
        "annotations": {"rk.test/source": "k3s"},
    }
    if c.namespaced:
        meta["namespace"] = ns
    spec: dict[str, Any] = {
        "color": ("red", "green", "blue")[(c.index + n) % 3],
        "size": 10 * c.index + n,
        "replicas": 1 + n,
        "tags": [f"t{c.index}", f"n{n}"],
        "nested": {"level": n, "items": [{"key": "a", "weight": 0.5}, {"key": "b", "weight": 2}]},
    }
    if c.preserve:
        spec["config"] = {"free": {"form": [1, "two", {"three": 3}]}}
    if c.int_or_string:
        spec["port"] = "http" if n % 2 else 8080
    return {"apiVersion": f"{c.group}/{version}", "kind": c.kind, "metadata": meta, "spec": spec}


def cr_status(c: CrdSpec, n: int) -> dict[str, Any]:
    st: dict[str, Any] = {
        "phase": "Ready",
        "replicas": 1 + n,
        "observedGeneration": 2,
        "conditions": [{"type": "Ready", "status": "True", "reason": "Imported"}],
    }
    if c.selector:
        st["selector"] = f"crd={c.index}"
    return st


def crd_key(c: CrdSpec) -> str:
    return f"/registry/apiextensions.k8s.io/customresourcedefinitions/{c.name}"


def crd_expected(fx: Fixture) -> list[Expected]:
    """Every imported CRD definition (all `CRD_COUNT` of them live outside
    `fx.expected`, which holds the objects they serve and the built-ins), as the gate
    reads it back: `fx.expected` plus these is every imported object."""
    out: list[Expected] = []
    for c in fx.crds:
        key = crd_key(c)
        rev = max(e.rev for e in fx.events if e.key == key and e.value is not None)
        # The server's CRD controller rewrites status: never rv-stable.
        out.append(Expected(CRD_RESOURCE, "", c.name, crd_object(c), rev, False))
    return out


def add_custom_resources(fx: Fixture) -> None:
    for c in fx.crds:
        fx.put(crd_key(c), json.dumps(crd_object(c), sort_keys=True).encode())
    for c in fx.crds:
        ns_list = NAMESPACES if c.namespaced else ("",)
        for n in range(3):
            # n=0/1 share a namespace (owner references), n=2 lives in the other one.
            ns = ns_list[(n // 2) % len(ns_list)]
            name = f"{c.kind.lower()}-{n}"
            # Objects stored at the older served version stay there (no storage migration).
            version = c.storage
            if n == 1 and len(c.served) > 1:
                version = next(v for v in c.served if v != c.storage)
            obj = cr_object(c, ns, name, n, version)
            key = cr_key(c, ns, name)
            if n == 2 and c.index % 3 == 1:
                # Created, then deleted: must stay deleted.
                fx.put(key, json.dumps(obj, sort_keys=True).encode())
                fx.delete(key)
                fx.deleted.append((f"{c.plural}.{c.group}", ns, name))
                continue
            fx.put(key, json.dumps(obj, sort_keys=True).encode())
            if n == 0:
                # An update (spec + generation) and a status write: version 3.
                obj = copy.deepcopy(obj)
                obj["metadata"]["generation"] = 2
                obj["spec"]["size"] += 1
                fx.put(key, json.dumps(obj, sort_keys=True).encode())
                if c.status:
                    obj = copy.deepcopy(obj)
                    obj["status"] = cr_status(c, n)
                    fx.put(key, json.dumps(obj, sort_keys=True).encode())
            if n == 1 and c.namespaced:
                owner = fx.expected.get((f"{c.plural}.{c.group}", ns_list[0], f"{c.kind.lower()}-0"))
                if owner is not None and owner.namespace == ns:
                    obj = copy.deepcopy(obj)
                    obj["metadata"]["ownerReferences"] = [{
                        "apiVersion": owner.obj["apiVersion"], "kind": c.kind,
                        "name": owner.name, "uid": owner.obj["metadata"]["uid"],
                        "controller": True, "blockOwnerDeletion": True,
                    }]
                    fx.put(key, json.dumps(obj, sort_keys=True).encode())
            fx.expected[(f"{c.plural}.{c.group}", ns, name)] = Expected(
                f"{c.plural}.{c.group}", ns, name, obj, fx.rev, True
            )


def meta(name: str, n: int, ns: str = "", labels: dict[str, str] | None = None) -> dict[str, Any]:
    m: dict[str, Any] = {"name": name, "uid": uid(n), "creationTimestamp": CREATED,
                         "labels": labels or {"app": "imported"}}
    if ns:
        m["namespace"] = ns
    return m


def add_builtins(fx: Fixture) -> None:
    for i, ns in enumerate(NAMESPACES):
        fx.store_obj(f"/registry/namespaces/{ns}", "namespaces", {
            "apiVersion": "v1", "kind": "Namespace", "metadata": meta(ns, 100 + i, labels={"team": ns}),
            "spec": {"finalizers": ["kubernetes"]}, "status": {"phase": "Active"}}, pb=True, rv_stable=False)
    for i in range(3):
        ns = NAMESPACES[i % 2]
        fx.store_obj(f"/registry/configmaps/{ns}/settings-{i}", "configmaps", {
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": meta(f"settings-{i}", 200 + i, ns),
            "data": {"mode": f"m{i}", "blob": "y" * (5000 if i == 0 else 10)}}, pb=True)
    fx.store_obj("/registry/secrets/team-a/creds", "secrets", {
        "apiVersion": "v1", "kind": "Secret", "metadata": meta("creds", 300, "team-a"),
        "type": "Opaque", "data": {"user": "YWRtaW4=", "pass": "c2VjcmV0"}}, pb=True)
    fx.store_obj("/registry/serviceaccounts/team-a/builder", "serviceaccounts", {
        "apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta("builder", 301, "team-a"),
        "automountServiceAccountToken": False}, pb=True, rv_stable=False)
    fx.store_obj("/registry/services/specs/team-a/web", "services", {
        "apiVersion": "v1", "kind": "Service", "metadata": meta("web", 400, "team-a"),
        "spec": {"type": "ClusterIP", "clusterIP": fx.service_ip, "clusterIPs": [fx.service_ip],
                 "ipFamilies": ["IPv4"], "ipFamilyPolicy": "SingleStack", "sessionAffinity": "None",
                 "internalTrafficPolicy": "Cluster", "selector": {"app": "web"},
                 "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}]},
        "status": {"loadBalancer": {}}}, pb=False, rv_stable=False)
    fx.store_obj("/registry/services/specs/team-b/edge", "services", {
        "apiVersion": "v1", "kind": "Service", "metadata": meta("edge", 401, "team-b"),
        "spec": {"type": "NodePort", "clusterIP": "10.96.0.51", "clusterIPs": ["10.96.0.51"],
                 "ipFamilies": ["IPv4"], "ipFamilyPolicy": "SingleStack", "sessionAffinity": "None",
                 "externalTrafficPolicy": "Cluster", "internalTrafficPolicy": "Cluster",
                 "selector": {"app": "edge"},
                 "ports": [{"port": 443, "targetPort": 8443, "nodePort": fx.node_port, "protocol": "TCP"}]},
        "status": {"loadBalancer": {}}}, pb=False, rv_stable=False)
    fx.store_obj("/registry/deployments/team-a/api", "deployments.apps", {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta("api", 500, "team-a"),
        "spec": {"replicas": 0, "revisionHistoryLimit": 3, "progressDeadlineSeconds": 600,
                 "selector": {"matchLabels": {"app": "api"}},
                 "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"}},
                 "template": {"metadata": {"labels": {"app": "api"}},
                              "spec": {"containers": [{"name": "api", "image": "registry.example/api:1.2.3",
                                                       "ports": [{"containerPort": 8080, "protocol": "TCP"}]}]}}},
        "status": {}}, pb=False, rv_stable=False)
    rbac = "rbac.authorization.k8s.io"
    fx.store_obj("/registry/roles/team-a/reader", f"roles.{rbac}", {
        "apiVersion": f"{rbac}/v1", "kind": "Role", "metadata": meta("reader", 600, "team-a"),
        "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]}, pb=False)
    fx.store_obj("/registry/rolebindings/team-a/reader", f"rolebindings.{rbac}", {
        "apiVersion": f"{rbac}/v1", "kind": "RoleBinding", "metadata": meta("reader", 601, "team-a"),
        "roleRef": {"apiGroup": rbac, "kind": "Role", "name": "reader"},
        "subjects": [{"kind": "ServiceAccount", "name": "builder", "namespace": "team-a"}]}, pb=False)
    fx.store_obj("/registry/clusterroles/imported-viewer", f"clusterroles.{rbac}", {
        "apiVersion": f"{rbac}/v1", "kind": "ClusterRole", "metadata": meta("imported-viewer", 602),
        "rules": [{"apiGroups": ["alpha.import.rk.test"], "resources": ["*"], "verbs": ["get", "list", "watch"]}]},
        pb=False)
    fx.store_obj("/registry/clusterrolebindings/imported-viewer", f"clusterrolebindings.{rbac}", {
        "apiVersion": f"{rbac}/v1", "kind": "ClusterRoleBinding", "metadata": meta("imported-viewer", 603),
        "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": "imported-viewer"},
        "subjects": [{"kind": "Group", "name": "imported:viewers", "apiGroup": rbac}]}, pb=False)
    net = "networking.k8s.io"
    fx.store_obj("/registry/networkpolicies/team-a/deny-all", f"networkpolicies.{net}", {
        "apiVersion": f"{net}/v1", "kind": "NetworkPolicy", "metadata": meta("deny-all", 700, "team-a"),
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}}, pb=False)
    fx.store_obj("/registry/ingressclasses/imported", f"ingressclasses.{net}", {
        "apiVersion": f"{net}/v1", "kind": "IngressClass", "metadata": meta("imported", 701),
        "spec": {"controller": "example.com/ingress"}}, pb=False)
    fx.store_obj("/registry/ingress/team-a/web", f"ingresses.{net}", {
        "apiVersion": f"{net}/v1", "kind": "Ingress", "metadata": meta("web", 702, "team-a"),
        "spec": {"ingressClassName": "imported", "rules": [{"host": "web.example", "http": {"paths": [{
            "path": "/", "pathType": "Prefix",
            "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]},
        "status": {"loadBalancer": {}}}, pb=False)
    fx.store_obj("/registry/priorityclasses/imported-high", "priorityclasses.scheduling.k8s.io", {
        "apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass", "metadata": meta("imported-high", 800),
        "value": 100000, "globalDefault": False, "description": "imported", "preemptionPolicy": "PreemptLowerPriority"},
        pb=False)
    fx.store_obj("/registry/leases/team-a/imported-lock", "leases.coordination.k8s.io", {
        "apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": meta("imported-lock", 900, "team-a"),
        "spec": {"holderIdentity": "old-node", "leaseDurationSeconds": 15}}, pb=False)
    # FlowSchemas are imported. Use a distinct name so bootstrap cannot replace the fixture.
    flow = "flowcontrol.apiserver.k8s.io"
    fx.store_obj("/registry/flowschemas/imported", f"flowschemas.{flow}", {
        "apiVersion": f"{flow}/v1", "kind": "FlowSchema", "metadata": meta("imported", 901),
        "spec": {"priorityLevelConfiguration": {"name": "catch-all"}, "matchingPrecedence": 9000,
                 "rules": [{"subjects": [{"kind": "Group", "group": {"name": "imported:viewers"}}],
                            "resourceRules": [{"verbs": ["get"], "apiGroups": [""],
                                               "resources": ["configmaps"], "namespaces": ["team-a"]}]}]}},
        pb=False, rv_stable=False)


def add_non_portable(fx: Fixture) -> None:
    """Keys every real K3s datastore holds that must be skipped, never rejected."""
    skips = [
        ("/registry/events/team-a/web.17a", b'{"kind":"Event"}', 7),
        ("/registry/masterleases/10.0.0.1", b"{}", 3),
        ("/bootstrap/2b5a1c0de", b"opaque-k3s-bootstrap-blob", 0),
        ("/registry/services/specs/default/kubernetes", b"{}", 0),
        ("/registry/services/endpoints/default/kubernetes", b"{}", 0),
        ("/registry/endpointslices/default/kubernetes", b"{}", 0),
        ("/registry/ranges/serviceips", b"{}", 0),
        (
            "/registry/apiregistration.k8s.io/apiservices/v1.apps",
            json.dumps({
                "apiVersion": "apiregistration.k8s.io/v1",
                "kind": "APIService",
                "metadata": {
                    "name": "v1.apps",
                    "labels": {"kube-aggregator.kubernetes.io/automanaged": "onstart"},
                },
                "spec": {
                    "group": "apps",
                    "version": "v1",
                    "groupPriorityMinimum": 1000,
                    "versionPriority": 15,
                },
            }).encode(),
            0,
        ),
        ("/registry/health", b'{"health":"true"}', 0),
    ]
    for key, value, lease in skips:
        fx.put(key, value, lease)
        fx.skipped_keys.append(key)


def build(with_rejects: bool = False) -> Fixture:
    fx = Fixture(crd_specs())
    add_builtins(fx)
    add_custom_resources(fx)
    fx.next_rev()  # a revision kine records as a `gap-` row (etcd has no key there)
    fx.gap_revs.append(fx.rev)
    add_non_portable(fx)
    if with_rejects:
        c = fx.crds[0]
        bad = cr_object(c, "team-a", "bad-envelope", 9, c.storage)
        # F-333-A2-R3-1: persisted CR import checks the envelope (root/metadata
        # objects and key/kind/version identity) and reports value mismatches as
        # report-only value_findings. Corrupt metadata to test fail-closed reject.
        bad["metadata"] = "not-an-object"
        key = cr_key(c, "team-a", "bad-envelope")
        fx.put(key, json.dumps(bad).encode())
        fx.reject_keys.append(key)
    fx.skipped_keys.sort()
    validate(fx)
    return fx


def validate(fx: Fixture) -> None:
    check(len(fx.crds) == CRD_COUNT, "28 CRDs")
    check(len({c.name for c in fx.crds}) == CRD_COUNT, "distinct CRD names")
    check(len({c.kind for c in fx.crds}) == CRD_COUNT, "distinct kinds")
    check(any(not c.namespaced for c in fx.crds) and any(c.namespaced for c in fx.crds), "both scopes")
    check(any(c.storage == "v1beta1" for c in fx.crds), "storage on v1beta1")
    check(any(c.storage == "v1" and "v1beta1" in c.served for c in fx.crds), "v1 storage with v1beta1 served")
    check(sum(c.scale for c in fx.crds) >= 5 and sum(c.status for c in fx.crds) >= 20, "subresources")
    check(any(c.selector for c in fx.crds), "scale label selector")
    check(any(c.cel for c in fx.crds) and any(c.preserve for c in fx.crds), "CEL and preserve-unknown")
    revs = [e.rev for e in fx.events]
    check(revs == sorted(revs) and len(set(revs)) == len(revs), "strictly increasing revisions")
    check(min(revs) >= 2, "etcd revisions start at 2")


# --------------------------------------------------------------------------- etcd (bbolt)


def fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def rev_key(rev: int, tomb: bool = False) -> bytes:
    return struct.pack(">Q", rev) + b"_" + struct.pack(">Q", 0) + (b"t" if tomb else b"")


def keyvalue(key: bytes, c: int, m: int, ver: int, value: bytes, lease: int) -> bytes:
    out = _len(1, key) + _int(2, c) + _int(3, m) + _int(4, ver)
    if value:
        out += _len(5, value)
    return out + _int(6, lease)


def replay(events: list[Event]):
    """Yields `(event, (create, mod, version, value) of the previous live state | None)`."""
    live: dict[str, tuple[int, int, int, bytes]] = {}
    for e in events:
        prev = live.get(e.key)
        yield e, prev
        if e.value is None:
            live.pop(e.key, None)
        else:
            c, ver = (e.rev, 1) if prev is None else (prev[0], prev[2] + 1)
            live[e.key] = (c, e.rev, ver, e.value)


def _leaf(entries: list[tuple[int, bytes, bytes]]) -> bytearray:
    p = bytearray(16 + 16 * len(entries))
    struct.pack_into("<HH", p, 8, 0x02, len(entries))
    for i, (flags, k, v) in enumerate(entries):
        at = 16 + 16 * i
        struct.pack_into("<IIII", p, at, flags, len(p) - at, len(k), len(v))
        p += k + v
    return p


def _branch(children: list[tuple[bytes, int]]) -> bytearray:
    p = bytearray(16 + 16 * len(children))
    struct.pack_into("<HH", p, 8, 0x01, len(children))
    for i, (k, pg) in enumerate(children):
        at = 16 + 16 * i
        struct.pack_into("<IIQ", p, at, len(p) - at, len(k), pg)
        p += k
    return p


class _Bolt:
    def __init__(self) -> None:
        self.pages = bytearray()
        self.next = 3

    def push(self, page: bytearray) -> int:
        pid = self.next
        n = max(1, -(-len(page) // PAGE))
        struct.pack_into("<Q", page, 0, pid)
        struct.pack_into("<I", page, 12, n - 1)
        page += bytes(n * PAGE - len(page))
        self.pages += page
        self.next += n
        return pid

    def tree(self, entries: list[tuple[int, bytes, bytes]], per_leaf: int, fanout: int) -> int:
        level = []
        for i in range(0, len(entries), per_leaf):
            chunk = entries[i:i + per_leaf]
            level.append((chunk[0][1], self.push(_leaf(chunk))))
        while len(level) > 1:
            level = [(c[0][0], self.push(_branch(c))) for c in (level[i:i + fanout] for i in range(0, len(level), fanout))]
        return level[0][1]


def _meta_page(pid: int, root: int, total: int, txid: int) -> bytes:
    p = bytearray(PAGE)
    struct.pack_into("<QH", p, 0, pid, 0x04)
    m = struct.pack("<IIIIQQQQQ", 0xED0CDAED, 2, PAGE, 0, root, 0, 2, total, txid)
    p[16:16 + 56] = m
    struct.pack_into("<Q", p, 16 + 56, fnv1a64(m))
    return bytes(p)


def etcd_snapshot(fx: Fixture) -> bytes:
    revs: list[tuple[int, bytes, bytes]] = []
    for e, prev in replay(fx.events):
        if e.value is None:
            revs.append((0, rev_key(e.rev, True), keyvalue(e.key.encode(), 0, e.rev, 0, b"", 0)))
        else:
            c, ver = (e.rev, 1) if prev is None else (prev[0], prev[2] + 1)
            revs.append((0, rev_key(e.rev), keyvalue(e.key.encode(), c, e.rev, ver, e.value, e.lease)))
    b = _Bolt()
    key_root = b.tree(revs, per_leaf=7, fanout=5)
    meta_entries = [
        (0, b"consistent_index", struct.pack(">Q", 4242)),
        (0, b"finishedCompactRev", rev_key(COMPACTED)),
        (0, b"scheduledCompactRev", rev_key(COMPACTED)),
        (0, b"term", struct.pack(">Q", 3)),
    ]
    inline = bytes(16) + bytes(_leaf(meta_entries))
    members_inline = bytes(16) + bytes(_leaf([(0, b"8e9e05c52164694d", b'{"id":1}')]))
    root = b.push(_leaf([
        (1, b"key", struct.pack("<QQ", key_root, 0)),
        (1, b"members", members_inline),
        (1, b"meta", inline),
    ]))
    free = bytearray(PAGE)
    struct.pack_into("<QH", free, 0, 2, 0x10)
    db = _meta_page(0, root, b.next, 10) + _meta_page(1, root, b.next, 11) + bytes(free) + bytes(b.pages)
    return db + hashlib.sha256(db).digest()


def read_etcd_keys(db: bytes) -> dict[bytes, tuple[int, int, int]]:
    """Independent minimal bbolt reader (self-test): live key -> (create, mod, version)."""
    ps = struct.unpack_from("<I", db, 16 + 8)[0]
    metas = []
    for off in (0, ps):
        m = db[off + 16:off + 16 + 64]
        if struct.unpack_from("<I", m, 0)[0] == 0xED0CDAED and fnv1a64(m[:56]) == struct.unpack_from("<Q", m, 56)[0]:
            metas.append((struct.unpack_from("<Q", m, 48)[0], struct.unpack_from("<Q", m, 16)[0]))
    check(metas, "valid meta")
    root = max(metas)[1]

    def walk(page: bytes, inline: bool):
        flags, count = struct.unpack_from("<HH", page, 8)
        for i in range(count):
            at = 16 + 16 * i
            if flags & 1:
                pos, ks, pg = struct.unpack_from("<IIQ", page, at)
                yield from walk(db[pg * ps:], False)
            else:
                fl, pos, ks, vs = struct.unpack_from("<IIII", page, at)
                k = page[at + pos:at + pos + ks]
                yield fl, k, page[at + pos + ks:at + pos + ks + vs]

    buckets = {k: v for fl, k, v in walk(db[root * ps:], False) if fl & 1}
    kroot = struct.unpack_from("<Q", buckets[b"key"], 0)[0]
    live: dict[bytes, tuple[int, int, int]] = {}
    for _, k, v in walk(db[kroot * ps:], False):
        fields: dict[int, Any] = {}
        i = 0
        while i < len(v):
            tag, i = _read_varint(v, i)
            if tag & 7 == 2:
                n, i = _read_varint(v, i)
                fields[tag >> 3] = v[i:i + n]
                i += n
            else:
                fields[tag >> 3], i = _read_varint(v, i)
        if k.endswith(b"t") and len(k) == 18:
            live.pop(fields[1], None)
        else:
            live[fields[1]] = (fields.get(2, 0), fields.get(3, 0), fields.get(4, 0))
    return live


def _read_varint(b: bytes, i: int) -> tuple[int, int]:
    n = shift = 0
    while True:
        x = b[i]
        i += 1
        n |= (x & 0x7F) << shift
        shift += 7
        if not x & 0x80:
            return n, i


# --------------------------------------------------------------------------- kine (SQLite)

KINE_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS kine
    (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name INTEGER,
        created INTEGER,
        deleted INTEGER,
        create_revision INTEGER,
        prev_revision INTEGER,
        lease INTEGER,
        value BLOB,
        old_value BLOB
    )""",
    "CREATE INDEX IF NOT EXISTS kine_name_index ON kine (name)",
    "CREATE INDEX IF NOT EXISTS kine_name_id_index ON kine (name,id)",
    "CREATE INDEX IF NOT EXISTS kine_id_deleted_index ON kine (id,deleted)",
    "CREATE INDEX IF NOT EXISTS kine_prev_revision_index ON kine (prev_revision)",
    "CREATE UNIQUE INDEX IF NOT EXISTS kine_name_prev_revision_uindex ON kine (name, prev_revision)",
]


def kine_rows(fx: Fixture) -> list[tuple]:
    rows: list[tuple] = [(1, "compact_rev_key", 0, 0, 0, COMPACTED, 0, b"", b"")]
    for e, prev in replay(fx.events):
        c, p, old = (0, 0, b"") if prev is None else (prev[0], prev[1], prev[3])
        if e.value is None:
            rows.append((e.rev, e.key, 0, 1, c, p, 0, old, old))
        else:
            rows.append((e.rev, e.key, 1 if prev is None else 0, 0, c, p, e.lease, e.value, old))
    for g in fx.gap_revs:
        rows.append((g, f"gap-{g}", 0, 1, 0, g, 0, b"", b""))
    rows.sort()
    return rows


def kine_state_db(fx: Fixture, out_dir: Path, wal_tail: int = 12) -> Path:
    """Writes `state.db` + `state.db-wal`: the last `wal_tail` rows only in the WAL."""
    work = out_dir / "kine-live"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    live_db = work / "state.db"
    con = sqlite3.connect(str(live_db), isolation_level=None)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA wal_autocheckpoint=0")
        for stmt in KINE_SCHEMA:
            con.execute(stmt)
        rows = kine_rows(fx)
        ins = "INSERT INTO kine(id, name, created, deleted, create_revision, prev_revision, lease, value, old_value) VALUES (?,?,?,?,?,?,?,?,?)"
        con.execute("BEGIN")
        con.executemany(ins, rows[:-wal_tail])
        con.execute("COMMIT")
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        for r in rows[-wal_tail:]:
            con.execute("BEGIN")
            con.execute(ins, r)
            con.execute("COMMIT")
        # Copy while the connection is open: the tail lives only in the WAL.
        out = out_dir / "state.db"
        shutil.copyfile(live_db, out)
        shutil.copyfile(str(live_db) + "-wal", str(out) + "-wal")
    finally:
        con.close()
    shutil.rmtree(work, ignore_errors=True)
    return out


# --------------------------------------------------------------------------- bundle


def final_objects(fx: Fixture) -> list[dict[str, Any]]:
    objs: list[dict[str, Any]] = []
    for ex in crd_expected(fx) + list(fx.expected.values()):
        o = copy.deepcopy(ex.obj)
        o["metadata"]["resourceVersion"] = str(ex.mod_rev)
        objs.append(o)
    return objs


def bundle(fx: Fixture) -> bytes:
    objs = final_objects(fx)
    crds = [o for o in objs if o["kind"] == "CustomResourceDefinition"]
    rest = [o for o in objs if o["kind"] != "CustomResourceDefinition"]
    # Two documents, like `kubectl get crd -o json; kubectl get <types> -A -o json`.
    return (json.dumps({"apiVersion": "v1", "kind": "List", "items": crds}) + "\n"
            + json.dumps({"apiVersion": "v1", "kind": "List", "items": rest}) + "\n").encode()


def write_all(fx: Fixture, out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    etcd = out_dir / "etcd-snapshot.db"
    etcd.write_bytes(etcd_snapshot(fx))
    sqlite_path = kine_state_db(fx, out_dir)
    bpath = out_dir / "bundle.json"
    bpath.write_bytes(bundle(fx))
    return {"etcd": etcd, "sqlite": sqlite_path, "bundle": bpath}
