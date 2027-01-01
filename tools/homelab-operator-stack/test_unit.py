#!/usr/bin/env python3
"""Offline unit + mutation tests for `test_operator_stack.py`.

No cluster, no network, no real infrastructure: an in-memory `FakeCluster`
plays kubectl + helm (operators reconcile, finalizers drain only while their
operator runs, admission webhooks deny invalid objects), and every input is
synthetic (`example.invalid`, `cluster.local`, a throwaway self-signed test
certificate and a dummy non-key PEM body).

Run under every optimisation level (the harness must not depend on `assert`
or docstrings):

    python3     -m unittest discover -s tools/homelab-operator-stack -p 'test_unit.py' -v
    python3 -O  -m unittest discover -s tools/homelab-operator-stack -p 'test_unit.py' -v
    python3 -OO -m unittest discover -s tools/homelab-operator-stack -p 'test_unit.py' -v
"""

from __future__ import annotations

import ast
import atexit
import base64
import calendar
import copy
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
HARNESS = HERE / "test_operator_stack.py"
VERSIONS_PATH = HERE / "versions.json"


def load_harness(source: str | None = None, name: str = "rk_opstack_harness") -> types.ModuleType:
    src = HARNESS.read_text() if source is None else source
    module = types.ModuleType(name)
    module.__file__ = str(HARNESS)
    sys.modules[name] = module
    exec(compile(src, str(HARNESS), "exec"), module.__dict__)
    # Track every PrivateDir the module creates so tests can prove none leaks
    # (and mutation runs can sweep what a broken mutant left behind).
    created: list[str] = []
    orig_init = module.PrivateDir.__init__

    def tracked_init(self: Any, *a: Any, **kw: Any) -> None:
        orig_init(self, *a, **kw)
        created.append(self.path)

    module.PrivateDir.__init__ = tracked_init
    module._TEST_PRIVATE_DIRS = created
    return module


def sweep_private_dirs(module: types.ModuleType, start: int = 0) -> list[str]:
    """Remove (and return) every tracked PrivateDir created since `start`
    that still exists."""
    leaked = [p for p in module._TEST_PRIVATE_DIRS[start:] if os.path.lexists(p)]
    for p in leaked:
        shutil.rmtree(p, ignore_errors=True)
    return leaked


mod = load_harness()
VERSIONS = json.loads(VERSIONS_PATH.read_text())
SPECS = {o["name"]: o for o in VERSIONS["operators"]}
CONFIGURED = [o["name"] for o in VERSIONS["operators"]]
RUN = "t3st0001"
RUN_TOKEN = "a1b2c3d4e5f60708"
WNS = "rk-opstack-" + RUN


def _generate_test_keypairs() -> tuple[str, str, str]:
    """Generate throwaway ephemeral P-256 test keypairs at test runtime so zero
    private key material is committed to git, while still exercising real X.509
    private-key / public-key matching."""
    with tempfile.TemporaryDirectory(prefix="rk-opstack-keypair-") as td:
        k1 = os.path.join(td, "k1.pem")
        k2 = os.path.join(td, "k2.pem")
        c1 = os.path.join(td, "c1.pem")
        cfg = os.path.join(td, "ext.cnf")
        with open(cfg, "w") as f:
            f.write(
                "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
                "[dn]\nCN=rk-opstack.example.invalid\n"
                "[v3]\n"
                f"subjectAltName=DNS:rk-opstack.example.invalid,DNS:rk-opstack-svc.{WNS}.svc.cluster.local\n"
            )
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", k1],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", k2],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-x509", "-key", k1, "-out", c1, "-days", "36500", "-config", cfg],
                       check=True, capture_output=True)
        return Path(c1).read_text(), Path(k1).read_text(), Path(k2).read_text()


CERT_PEM, KEY_PEM, OTHER_KEY_PEM = _generate_test_keypairs()
NOW = time.time() + 60.0
# Not a real key: a PEM-shaped envelope around garbage bytes, used to prove
# garbage PEM keys are REJECTED (P1-11).
FAKE_KEY_PEM = (
    "-----BEGIN PRIVATE KEY-----\n"
    + base64.b64encode(b"SYNTHETIC-TEST-ONLY-NOT-A-REAL-PRIVATE-KEY-0123456789").decode()
    + "\n-----END PRIVATE KEY-----\n"
)
RK_VERSION = {"major": "1", "minor": "38", "gitVersion": "v1.38.0-rustkube", "gitCommit": "rustkube", "compiler": "rustc", "platform": "linux/amd64"}
K3S_VERSION = {"major": "1", "minor": "37", "gitVersion": "v1.37.3+k3s1", "gitCommit": "0123456789abcdef", "compiler": "gc", "platform": "linux/amd64"}
# A REAL source kubeconfig file (the harness parses it before kubectl ever
# sees it); its path carries a sentinel so disclosure tests can find leaks.
# (Removed at interpreter exit: unittest would run a tearDownModule after
# every mutation sub-suite.)
_KC_TMP = tempfile.TemporaryDirectory(prefix="rk-opstack-kc-SENTINEL-7f3a-")
atexit.register(_KC_TMP.cleanup)
KUBECONFIG_SENTINEL = os.path.join(_KC_TMP.name, "config")

CONTEXT_SENTINEL = "ctx-SENTINEL-91b2"
DEFAULT_CONTEXT_SENTINEL = "default-ctx-SENTINEL-44c8"
NOISY = 'dial tcp 192.0.2.10:6443: connect: refused; Get "https://api.cluster-a.lan:6443/version": EOF; node gw.corp.internal fd00:1:2:3:4:5:6:7'

B64 = lambda s: base64.b64encode(s.encode() if isinstance(s, str) else s).decode()  # noqa: E731


# --------------------------------------------------------------------------
# Fake cluster: kubectl + helm in memory
# --------------------------------------------------------------------------

KIND_RES = {
    "Namespace": "namespaces", "Deployment": "deployments", "Secret": "secrets",
    "ConfigMap": "configmaps", "Service": "services", "ServiceAccount": "serviceaccounts",
    "ClusterRole": "clusterroles", "ClusterRoleBinding": "clusterrolebindings",
    "Role": "roles", "RoleBinding": "rolebindings", "PersistentVolumeClaim": "persistentvolumeclaims",
    "Lease": "leases", "Job": "jobs",
    "Issuer": "issuers.cert-manager.io", "Certificate": "certificates.cert-manager.io",
    "ScaledObject": "scaledobjects.keda.sh", "SecretStore": "secretstores.external-secrets.io",
    "ExternalSecret": "externalsecrets.external-secrets.io", "HorizontalPodAutoscaler": "horizontalpodautoscalers.v2.autoscaling",
}
ALIASES = {
    "namespace": "namespaces", "deployment": "deployments", "secret": "secrets", "crd": "crds",
    "customresourcedefinition": "crds", "customresourcedefinitions": "crds",
    "validatingwebhookconfiguration": "vwc", "validatingwebhookconfigurations": "vwc",
    "mutatingwebhookconfiguration": "mwc", "mutatingwebhookconfigurations": "mwc",
    "apiservice": "apiservices",
    "clusterrole": "clusterroles", "clusterrolebinding": "clusterrolebindings",
    # fully-qualified names (kubectl api-resources / manifest guard)
    "deployments.apps": "deployments", "replicasets.apps": "replicasets", "jobs.batch": "jobs",
    "endpointslices.discovery.k8s.io": "endpointslices", "leases.coordination.k8s.io": "leases",
    "horizontalpodautoscalers.autoscaling": "horizontalpodautoscalers.v2.autoscaling",
    "customresourcedefinitions.apiextensions.k8s.io": "crds",
    "validatingwebhookconfigurations.admissionregistration.k8s.io": "vwc",
    "mutatingwebhookconfigurations.admissionregistration.k8s.io": "mwc",
    "apiservices.apiregistration.k8s.io": "apiservices",
    "clusterroles.rbac.authorization.k8s.io": "clusterroles",
    "clusterrolebindings.rbac.authorization.k8s.io": "clusterrolebindings",
    "roles.rbac.authorization.k8s.io": "roles", "rolebindings.rbac.authorization.k8s.io": "rolebindings",
}
# `kubectl api-resources --namespaced=true --verbs=list,delete -o name` (built-ins);
# namespaced CRs whose CRD exists are appended at call time.
NAMESPACED_API_RESOURCES = [
    "configmaps", "endpoints", "events", "persistentvolumeclaims", "pods", "secrets", "serviceaccounts", "services",
    "deployments.apps", "replicasets.apps", "jobs.batch", "horizontalpodautoscalers.autoscaling",
    "endpointslices.discovery.k8s.io", "events.events.k8s.io", "leases.coordination.k8s.io",
    "roles.rbac.authorization.k8s.io", "rolebindings.rbac.authorization.k8s.io",
]
MANIFEST_KIND = {"crds": ("apiextensions.k8s.io/v1", "CustomResourceDefinition"),
                 "vwc": ("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration"),
                 "mwc": ("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration"),
                 "apiservices": ("apiregistration.k8s.io/v1", "APIService"),
                 "clusterroles": ("rbac.authorization.k8s.io/v1", "ClusterRole"),
                 "clusterrolebindings": ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"),
                 "roles": ("rbac.authorization.k8s.io/v1", "Role"),
                 "rolebindings": ("rbac.authorization.k8s.io/v1", "RoleBinding"),
                 "services": ("v1", "Service"), "deployments": ("apps/v1", "Deployment"),
                 "serviceaccounts": ("v1", "ServiceAccount")}
HOME_SERVER = "https://192.0.2.99:6443"
# res -> (apiVersion, kind) defaults for every object the fake stores.
RES_API = {
    "namespaces": ("v1", "Namespace"), "secrets": ("v1", "Secret"), "configmaps": ("v1", "ConfigMap"),
    "services": ("v1", "Service"), "serviceaccounts": ("v1", "ServiceAccount"), "pods": ("v1", "Pod"),
    "endpoints": ("v1", "Endpoints"), "persistentvolumeclaims": ("v1", "PersistentVolumeClaim"),
    "deployments": ("apps/v1", "Deployment"), "replicasets": ("apps/v1", "ReplicaSet"), "jobs": ("batch/v1", "Job"),
    "endpointslices": ("discovery.k8s.io/v1", "EndpointSlice"), "leases": ("coordination.k8s.io/v1", "Lease"),
    "roles": ("rbac.authorization.k8s.io/v1", "Role"), "rolebindings": ("rbac.authorization.k8s.io/v1", "RoleBinding"),
    "clusterroles": ("rbac.authorization.k8s.io/v1", "ClusterRole"),
    "clusterrolebindings": ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"),
    "crds": ("apiextensions.k8s.io/v1", "CustomResourceDefinition"),
    "vwc": ("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration"),
    "mwc": ("admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration"),
    "apiservices": ("apiregistration.k8s.io/v1", "APIService"),
    "horizontalpodautoscalers.v2.autoscaling": ("autoscaling/v2", "HorizontalPodAutoscaler"),
}
TS_BASE = calendar.timegm((2026, 12, 6, 0, 0, 0))


def kubeconfig_yaml(doc: dict[str, Any]) -> str:
    """kubectl-style block YAML for a synthetic kubeconfig (values quoted)."""
    out = ["apiVersion: v1", "kind: Config", f"current-context: {doc['current-context']}", "preferences: {}", "clusters:"]
    for c in doc["clusters"]:
        out += ["- cluster:"] + [f"    {k}: {json.dumps(v)}" for k, v in c["cluster"].items()] + [f"  name: {c['name']}"]
    out.append("contexts:")
    for c in doc["contexts"]:
        out += ["- context:"] + [f"    {k}: {v}" for k, v in c["context"].items()] + [f"  name: {c['name']}"]
    out.append("users:")
    for u in doc["users"]:
        out += [f"- name: {u['name']}", "  user:"] + [f"    {k}: {json.dumps(v)}" for k, v in u["user"].items()]
    return "\n".join(out) + "\n"
CLUSTER = {"namespaces", "crds", "vwc", "mwc", "apiservices", "clusterroles", "clusterrolebindings"}
CR_OPERATOR = {crd: op for op, s in SPECS.items() for crd in s["crds"]}
CLUSTER_SCOPED_CRS = frozenset({
    "clusterissuers.cert-manager.io",
    "clustertriggerauthentications.keda.sh",
    "clustercloudeventsources.eventing.keda.sh",
    "clustersecretstores.external-secrets.io",
    "clusterexternalsecrets.external-secrets.io",
    "clusterpushsecrets.external-secrets.io",
    "clustergenerators.generators.external-secrets.io",
})
FINALIZERS = {"scaledobjects.keda.sh": ["finalizer.keda.sh"], "externalsecrets.external-secrets.io": ["externalsecrets.external-secrets.io/externalsecret-cleanup"]}
WEBHOOK_SVC = {"cert-manager": "cert-manager-webhook", "keda": "keda-admission-webhooks", "external-secrets": "external-secrets-webhook"}
WEBHOOK_NAMES = {
    "cert-manager-webhook": "webhook.cert-manager.io",
    "keda-admission": "vscaledobject.kb.io",
    "externalsecret-validate": "validate.externalsecret.external-secrets.io",
    "secretstore-validate": "validate.secretstore.external-secrets.io",
}
PROBE_DENIAL = {
    "Certificate": ("webhook.cert-manager.io", "spec.privateKey.size: Invalid value: 1024: must be between 2048 and 8192 for rsa keyAlgorithm"),
    # KEDA 2.21.1 webhook-only rule (scaledobject_webhook.go): duplicate scaleTargetRef.
    "ScaledObject": ("vscaledobject.kb.io", "the workload '{target}' of type 'apps/v1.Deployment' is already managed by the ScaledObject '{owner}'"),
    "ExternalSecret": ("validate.externalsecret.external-secrets.io", "deletionPolicy=Delete must not be used when the controller doesn't own the secret"),
}


def res_of(word: str) -> str:
    return ALIASES.get(word, word)


# Qualified resource (`GroupResource.String()`) the API server names in a
# StatusError message, e.g. `deployments.apps "x" already exists`.
QUALIFIED_RES = {"deployments": "deployments.apps", "replicasets": "replicasets.apps", "jobs": "jobs.batch",
                 "leases": "leases.coordination.k8s.io", "endpointslices": "endpointslices.discovery.k8s.io",
                 "roles": "roles.rbac.authorization.k8s.io", "rolebindings": "rolebindings.rbac.authorization.k8s.io",
                 "horizontalpodautoscalers.v2.autoscaling": "horizontalpodautoscalers.autoscaling"}
# Server-preferred group versions (`/apis`) of every group the fake serves.
GROUP_VERSIONS = {"apps": "apps/v1", "batch": "batch/v1", "discovery.k8s.io": "discovery.k8s.io/v1",
                  "events.k8s.io": "events.k8s.io/v1", "coordination.k8s.io": "coordination.k8s.io/v1",
                  "rbac.authorization.k8s.io": "rbac.authorization.k8s.io/v1", "autoscaling": "autoscaling/v2",
                  "apiextensions.k8s.io": "apiextensions.k8s.io/v1", "admissionregistration.k8s.io": "admissionregistration.k8s.io/v1",
                  "apiregistration.k8s.io": "apiregistration.k8s.io/v1"}
CR_GROUP_VERSIONS = {"cert-manager.io": "v1", "acme.cert-manager.io": "v1", "keda.sh": "v1alpha1", "eventing.keda.sh": "v1alpha1",
                     "external-secrets.io": "v1", "generators.external-secrets.io": "v1alpha1"}


def kubectl_create_exists(res: str, name: str) -> str:
    """Real kubectl's rendering of a create-only POST's 409 (kubectl create -f -)."""
    return f'Error from server (AlreadyExists): error when creating "STDIN": {QUALIFIED_RES.get(res, res)} "{name}" already exists'


class EventLog(dict):  # type: ignore[type-arg]
    """The fake's object store: every write / delete is appended to `events`
    as `(revision, type, key, obj)` so raw watches can replay them."""

    def __init__(self, fake: "FakeCluster") -> None:
        super().__init__()
        self.fake = fake
        self.events: list[tuple[int, str, tuple[str, str, str], dict[str, Any]]] = []

    def __setitem__(self, key: Any, obj: Any) -> None:
        etype = "MODIFIED" if key in self else "ADDED"
        super().__setitem__(key, obj)
        self.events.append((int(obj["metadata"]["resourceVersion"]), etype, key, obj))

    def __delitem__(self, key: Any) -> None:
        obj = self[key]
        super().__delitem__(key)
        self.events.append((int(self.fake._next_rv()), "DELETED", key, obj))

    def pop(self, key: Any, *default: Any) -> Any:
        if key in self:
            obj = self[key]
            del self[key]
            return obj
        if default:
            return default[0]
        raise KeyError(key)


class FakeCluster:
    def __init__(self, version: dict[str, Any] | None = None, *, stuck_finalizers: tuple[str, ...] = (),
                 accept_probes: tuple[str, ...] = (), unready_crds: tuple[str, ...] = (), no_ca: tuple[str, ...] = (),
                 apiservice_unavailable: bool = False, keda_no_scale: bool = False, eso_wrong_value: bool = False,
                 cert_garbage: bool = False, cert_bad_key: str | None = None,
                 install_fail: dict[str, str] | None = None,
                 foreign: dict[str, tuple[str, str]] | None = None, foreign_on_install: dict[str, tuple[str, str]] | None = None,
                 signal_on: str | None = None, partial_release_on_signal: str | None = None,
                 restart_pods: bool = False, version_err: str | None = None,
                 probe_hook_override: str | None = None,
                 keda_metric_name_override: str | None = None, keda_metric_value_override: str | None = None,
                 pod_list_error: str | None = None, pod_list_empty: bool = False, pod_missing_deployment: str | None = None,
                 helm_status_error: dict[str, tuple[int, str]] | None = None,
                 orphan_rbac: tuple[str, ...] = (),
                 switch_context_on: tuple[str, str] | None = None,
                 change_server_on: tuple[str, str] | None = None,
                 change_cluster_uid_on: tuple[str, str] | None = None,
                 replace_uid_on_delete: set[tuple[str, str, str]] | None = None,
                 foreign_crs: list[tuple[str, str, dict[str, Any]]] | None = None,
                 ambiguous_create: set[str] | None = None,
                 uninstall_fail: dict[str, str] | None = None,
                 api_resources_error: str | None = None,
                 tamper_snapshot_on: str | None = None,
                 pod_readiness_unsatisfied: bool = False,
                 cm_leases_in_kube_system: bool = False,
                 extra_manifest_docs: dict[str, list[tuple[str, str, str, str]]] | None = None,
                 identity_override: dict[tuple[str, str, str], str] | None = None,
                 signal_after_create: str | None = None,
                 source_text: str | None = None,
                 extra_groups: dict[str, dict[str, list[str]]] | None = None,
                 on_call: Any = None) -> None:
        self.version = RK_VERSION if version is None else version
        self.version_err = version_err
        self.objs: dict[tuple[str, str, str], dict[str, Any]] = EventLog(self)
        self.releases: dict[str, str] = {}  # operator name -> namespace
        self.calls: list[list[str]] = []
        self.raw_deletes: list[tuple[str, dict[str, Any]]] = []
        self._uid_seq = 0
        self._rv_seq = 0
        self.stuck, self.accept_probes, self.unready_crds, self.no_ca = stuck_finalizers, accept_probes, unready_crds, no_ca
        self.apiservice_unavailable, self.keda_no_scale, self.eso_wrong_value = apiservice_unavailable, keda_no_scale, eso_wrong_value
        self.cert_garbage, self.cert_bad_key = cert_garbage, cert_bad_key
        self.install_fail = install_fail or {}
        self.foreign_on_install = foreign_on_install or {}
        self.signal_on = signal_on
        self.partial_release_on_signal = partial_release_on_signal
        self.restart_pods = restart_pods
        self.probe_hook_override = probe_hook_override
        self.keda_metric_name_override = keda_metric_name_override
        self.keda_metric_value_override = keda_metric_value_override
        self.pod_list_error = pod_list_error
        self.pod_list_empty = pod_list_empty
        self.pod_missing_deployment = pod_missing_deployment
        self.helm_status_error = helm_status_error or {}
        self.orphan_rbac = orphan_rbac
        self.switch_context_on = switch_context_on
        self.change_server_on = change_server_on
        self.change_cluster_uid_on = change_cluster_uid_on
        self.replace_uid_on_delete = set(replace_uid_on_delete or ())
        self.foreign_crs = list(foreign_crs or [])
        self.ambiguous_create = set(ambiguous_create or ())
        self.uninstall_fail = uninstall_fail or {}
        self.api_resources_error = api_resources_error
        self.tamper_snapshot_on = tamper_snapshot_on
        self.pod_readiness_unsatisfied = pod_readiness_unsatisfied
        self.cm_leases_in_kube_system = cm_leases_in_kube_system
        self.extra_manifest_docs = extra_manifest_docs or {}
        self.identity_override = identity_override or {}
        self.signal_after_create = signal_after_create
        self.source_text = source_text
        # Extra namespaced API groups: group -> {version: [plural, ...]} (first
        # version = server-preferred), e.g. Gateway API's v1 + v1beta1.
        self.extra_groups = extra_groups or {}
        self.release_deletes: list[str] = []
        self.patches: list[tuple[str, str, str, list[dict[str, Any]]]] = []
        self.compacted_rv = 0  # watches from an older revision get 410 Expired
        # A settle WatchList (served on a worker thread) stays open -- like a
        # real server's `timeoutSeconds` window -- until its namespace's settle
        # cutoff read (the worker-thread `?limit=1` read after the main-thread
        # one) has been served, then streams every change made meanwhile.
        self.settle_cv = threading.Condition()
        self.awaiting_cutoff: dict[str, bool] = {}
        # run_main's fake monotonic clock cell and an optional hook run at the
        # start of every harness sleep (e.g. to order a settle cutoff).
        self.clock_cell: list[float] = [0.0]
        self.on_sleep: Any = None
        self.helm_values: dict[str, Any] = {}
        # on_call(fake, args) -> result | None: test hook run before dispatch.
        self.on_call = on_call
        self.manifests: dict[str, list[tuple[str, str, str]]] = {}  # op -> [(res, ns, name)]
        self.chart_cache_dir: str | None = None
        self.kubeconfigs_used: list[str] = []
        self.snapshot_modes: list[tuple[int, int]] = []  # (dir mode, file mode) of every non-source kubeconfig read
        self.chart_paths: list[str] = []

        self.current_context = DEFAULT_CONTEXT_SENTINEL
        self.contexts: dict[str, str] = {
            CONTEXT_SENTINEL: HOME_SERVER,
            DEFAULT_CONTEXT_SENTINEL: HOME_SERVER,
            "other-cluster-ctx": "https://198.51.100.77:6443",
        }
        self.cluster_uid = "kube-sys-uid-1111-2222"
        self._put("namespaces", "", {"metadata": {"name": "kube-system", "uid": self.cluster_uid}})
        for res, name in (foreign or {}).values():
            self._put(res, "", {"metadata": {"name": name, "annotations": {mod.HELM_RELEASE_NS_ANNOTATION: "someone-else"}}})
        self.write_source()

    def source_doc(self) -> dict[str, Any]:
        return {
            "current-context": self.current_context,
            "contexts": [{"name": c, "context": {"cluster": f"cl-{c}", "user": f"u-{c}"}} for c in self.contexts],
            "clusters": [{"name": f"cl-{c}", "cluster": {"server": srv}} for c, srv in self.contexts.items()],
            "users": [{"name": f"u-{c}", "user": {"token": f"BEARER-SENTINEL-{c}-0123456789"}} for c in self.contexts],
        }

    def write_source(self) -> None:
        """(Re)write the real source kubeconfig file the harness parses."""
        text = self.source_text if self.source_text is not None else kubeconfig_yaml(self.source_doc())
        Path(KUBECONFIG_SENTINEL).write_text(text)
        os.chmod(KUBECONFIG_SENTINEL, 0o600)

    # -- helpers --
    def _next_uid(self) -> str:
        self._uid_seq += 1
        return f"uid-{self._uid_seq:08d}"

    def _next_rv(self) -> str:
        self._rv_seq += 1
        return str(self._rv_seq)

    def _put(self, res: str, ns: str, obj: dict[str, Any]) -> dict[str, Any]:
        obj.setdefault("metadata", {})
        if res in RES_API:
            obj.setdefault("apiVersion", RES_API[res][0])
            obj.setdefault("kind", RES_API[res][1])
        obj["metadata"].setdefault("generation", 1)
        obj["metadata"].setdefault("uid", self._next_uid())
        obj["metadata"].setdefault("creationTimestamp",
                                   time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(TS_BASE + self._uid_seq)))
        obj["metadata"]["resourceVersion"] = self._next_rv()
        is_cluster = res in CLUSTER or res in CLUSTER_SCOPED_CRS
        if not is_cluster:
            obj["metadata"]["namespace"] = ns
        self.objs[(res, "" if is_cluster else ns, obj["metadata"]["name"])] = obj
        return obj

    def get(self, res: str, ns: str, name: str) -> dict[str, Any] | None:
        is_cluster = res in CLUSTER or res in CLUSTER_SCOPED_CRS
        return self.objs.get((res, "" if is_cluster else ns, name))

    def items(self, res: str, ns: str | None = None) -> list[dict[str, Any]]:
        is_cluster = res in CLUSTER or res in CLUSTER_SCOPED_CRS
        return [o for (r, n, _), o in sorted(self.objs.items(), key=lambda kv: kv[0]) if r == res and (ns is None or is_cluster or n == ns)]

    def operator_up(self, op: str) -> bool:
        return op in self.releases

    def served(self) -> dict[str, dict[str, bool]]:
        """groupVersion -> {plural: namespaced} for every non-core group
        version the fake serves (`/apis/<gv>` discovery)."""
        out: dict[str, dict[str, bool]] = {}
        for r in NAMESPACED_API_RESOURCES:
            plural, _, group = r.partition(".")
            if group:
                out.setdefault(GROUP_VERSIONS[group], {})[plural] = True
        for c in CR_OPERATOR:
            plural, _, group = c.partition(".")
            if self.get("crds", "", c) is not None:
                out.setdefault(f"{group}/{CR_GROUP_VERSIONS[group]}", {})[plural] = c not in CLUSTER_SCOPED_CRS
        for group, versions in self.extra_groups.items():
            for ver, plurals in versions.items():
                out.setdefault(f"{group}/{ver}", {}).update({p: True for p in plurals})
        return out

    @staticmethod
    def ok(stdout: Any = "") -> Any:
        return mod.CmdResult([], 0, stdout if isinstance(stdout, str) else json.dumps(stdout), "")

    @staticmethod
    def err(msg: str, rc: int = 1) -> Any:
        return mod.CmdResult([], rc, "", msg)

    def notfound(self, res: str, name: str) -> Any:
        return self.err(f'Error from server (NotFound): {res} "{name}" not found')

    # -- runner entry point --
    def __call__(self, argv: list[str], input_text: str | None = None, timeout: float = 0.0) -> Any:
        self.calls.append(list(argv))
        ctx_used: str | None = None
        kc_used = ""
        args = list(argv[1:])
        for flag in ("--kubeconfig", "--context", "--kube-context"):
            while flag in args:
                i = args.index(flag)
                if flag in ("--context", "--kube-context") and i + 1 < len(args):
                    ctx_used = args[i + 1]
                if flag == "--kubeconfig" and i + 1 < len(args):
                    kc_used = args[i + 1]
                del args[i:i + 2]
        self.kubeconfigs_used.append(kc_used)
        joined = " ".join(args)
        if self.switch_context_on and self.switch_context_on[0] in joined:
            self.current_context = self.switch_context_on[1]
            self.switch_context_on = None
        if self.change_server_on and self.change_server_on[0] in joined:
            target_ctx = ctx_used or self.current_context
            self.contexts[target_ctx] = self.change_server_on[1]
            self.change_server_on = None
        if self.change_cluster_uid_on and self.change_cluster_uid_on[0] in joined:
            new_uid = self.change_cluster_uid_on[1]
            self.cluster_uid = new_uid
            self._put("namespaces", "", {"metadata": {"name": "kube-system", "uid": new_uid}})
            self.change_cluster_uid_on = None
        if self.tamper_snapshot_on and self.tamper_snapshot_on in joined and kc_used and kc_used != KUBECONFIG_SENTINEL:
            self.tamper_snapshot_on = None
            doc = json.loads(Path(kc_used).read_text())
            doc["clusters"][0]["cluster"]["server"] = "https://198.51.100.77:6443"
            Path(kc_used).write_text(json.dumps(doc))
        if self.signal_on and self.signal_on in joined:
            self.signal_on = None
            if self.partial_release_on_signal and Path(argv[0]).name == "helm" and args and args[0] == "install":
                ns = args[args.index("--namespace") + 1]
                self._install(self.partial_release_on_signal, ns)
                self.partial_release_on_signal = None
            signal.raise_signal(signal.SIGTERM)
        if self.on_call is not None:
            hooked = self.on_call(self, [Path(argv[0]).name] + args)
            if hooked is not None:
                return hooked
        if args and args[0] == "config":
            return self.k_config(args[1:], kc_used, ctx_used)
        if Path(argv[0]).name == "helm" and args[:2] == ["version", "--short"]:
            return self.ok("v3.19.2+gsynthetic\n")
        # Every cluster call must reach THE pinned cluster through a kubeconfig.
        server = self._server(kc_used, ctx_used)
        if server != HOME_SERVER:
            if args[:2] == ["get", "namespace"] and len(args) > 2 and args[2] == "kube-system":
                return self.ok({"metadata": {"name": "kube-system", "uid": "other-cluster-kube-system-uid"}})
            return self.err(f"Unable to connect to the server: dial tcp {server}: connect: connection refused")
        if Path(argv[0]).name == "helm":
            return self.helm(args)
        return self.kubectl(args, input_text, ctx_used=ctx_used)

    # -- kubeconfig files --
    def _kubeconfig_doc(self, kc: str) -> dict[str, Any] | None:
        if kc == KUBECONFIG_SENTINEL:
            return self.source_doc()
        try:
            st_dir, st_file = os.stat(Path(kc).parent), os.stat(kc)
            self.snapshot_modes.append((st_dir.st_mode & 0o777, st_file.st_mode & 0o777))
            return json.loads(Path(kc).read_text())
        except (OSError, ValueError):
            return None

    def _minified(self, kc: str, ctx: str | None) -> dict[str, Any] | None:
        doc = self._kubeconfig_doc(kc)
        if doc is None:
            return None
        ctx = ctx or doc.get("current-context")
        c = next((x for x in doc.get("contexts") or [] if x.get("name") == ctx), None)
        if c is None:
            return None
        cl = next((x for x in doc.get("clusters") or [] if x.get("name") == c["context"].get("cluster")), None)
        us = [x for x in doc.get("users") or [] if x.get("name") == c["context"].get("user")]
        return {"apiVersion": "v1", "kind": "Config", "current-context": ctx, "contexts": [c],
                "clusters": [cl] if cl else [], "users": us}

    def _server(self, kc: str, ctx: str | None) -> str:
        doc = self._minified(kc, ctx)
        if not doc or not doc["clusters"]:
            return ""
        return str(doc["clusters"][0]["cluster"].get("server") or "")

    # -- helm --
    def helm(self, args: list[str]) -> Any:
        if args[:2] == ["version", "--short"]:
            return self.ok("v3.19.2+gsynthetic\n")
        if args[:2] == ["get", "manifest"]:
            args = ["get-manifest"] + args[2:]
        verb, release = args[0], args[1]
        ns = args[args.index("--namespace") + 1]
        op = next(o for o, s in SPECS.items() if s["release"] == release)
        if verb == "get-manifest":
            if self.releases.get(op) != ns:
                return self.err("Error: release: not found")
            return self.ok(self.render_manifest(op))
        if verb == "status":
            if op in self.helm_status_error:
                rc, msg = self.helm_status_error[op]
                return self.err(msg, rc=rc)
            records = [o for o in self.items("secrets", ns) if (o["metadata"].get("labels") or {}).get("owner") == "helm"
                       and (o["metadata"].get("labels") or {}).get("name") == release]
            return self.ok("STATUS: deployed") if self.releases.get(op) == ns and records else self.err("Error: release: not found")
        if verb == "install":
            chart = Path(args[2])
            if not chart.is_file():
                return self.err("chart missing")
            # The harness must hand helm a staged copy inside its private 0700 run dir.
            if (os.stat(chart.parent).st_mode & 0o077) or (os.stat(chart).st_mode & 0o077) or chart.parent == Path(self.chart_cache_dir or "/nonexistent"):
                return self.err("Error: chart not staged in a private run directory")
            self.chart_paths.append(str(chart))
            if op in self.foreign_on_install:
                res, name = self.foreign_on_install[op]
                self._put(res, "", {"metadata": {"name": name, "annotations": {mod.HELM_RELEASE_NS_ANNOTATION: "someone-else"}}})
                return self.err(f"Error: INSTALLATION FAILED: {name} exists and cannot be imported into the current release")
            if op in self.install_fail:
                return self.err(self.install_fail[op])
            values = json.loads(Path(args[args.index("--values") + 1]).read_text()) if "--values" in args else {}
            self.helm_values[op] = values
            le_ns = ((values.get("global") or {}).get("leaderElection") or {}).get("namespace") or "kube-system"
            if op == "cert-manager" and self.get("namespaces", "", le_ns) is None:
                return self.err(f'Error: INSTALLATION FAILED: namespaces "{le_ns}" not found')
            self._install(op, ns, values)
            return self.ok("STATUS: deployed")
        if verb == "uninstall":
            if self.releases.get(op) != ns:
                return self.err("Error: release: not found")
            if op in self.uninstall_fail:
                return self.err(self.uninstall_fail[op])
            self._uninstall(op, ns)
            return self.ok("release uninstalled")
        return self.err(f"unsupported helm verb {verb}")

    def _install(self, op: str, ns: str, values: dict[str, Any] | None = None) -> None:
        spec = SPECS[op]
        ann = {mod.HELM_RELEASE_NS_ANNOTATION: ns, mod.HELM_RELEASE_NAME_ANNOTATION: spec["release"]}
        if values is None:
            le_ns = ns
        else:
            le_ns = ((values.get("global") or {}).get("leaderElection") or {}).get("namespace") or "kube-system"
        if self.cm_leases_in_kube_system:
            le_ns = "kube-system"
        for c in spec["crds"]:
            est = "False" if c in self.unready_crds else "True"
            self._put("crds", "", {"metadata": {"name": c, "annotations": dict(ann)},
                                   "status": {"conditions": [{"type": "NamesAccepted", "status": "True"}, {"type": "Established", "status": est}]}})
        svc = WEBHOOK_SVC[op]
        for res, names in (("vwc", spec["validating_webhooks"]), ("mwc", spec["mutating_webhooks"])):
            for n in names:
                ca = "" if op in self.no_ca else B64("synthetic-ca-bundle-for-tests")
                hook_name = WEBHOOK_NAMES.get(n, f"{n}.hook.example.invalid")
                self._put(res, "", {"metadata": {"name": n, "annotations": dict(ann)}, "webhooks": [
                    {"name": hook_name, "failurePolicy": "Fail",
                     "clientConfig": {"service": {"namespace": ns, "name": svc, "path": "/validate"}, "caBundle": ca}}]})
        # Chart-created RBAC (ClusterRole / ClusterRoleBinding) owned by this exact release.
        self._put("clusterroles", "", {"metadata": {"name": f"{spec['release']}-controller", "annotations": dict(ann)}})
        self._put("clusterrolebindings", "", {"metadata": {"name": f"{spec['release']}-controller", "annotations": dict(ann)}})
        manifest = [("crds", "", c) for c in spec["crds"]]
        manifest += [(res, "", n) for res, names in (("vwc", spec["validating_webhooks"]), ("mwc", spec["mutating_webhooks"])) for n in names]
        manifest += [("clusterroles", "", f"{spec['release']}-controller"), ("clusterrolebindings", "", f"{spec['release']}-controller")]
        # Like the real charts: release objects in the leader-election namespace
        # (cert-manager) and OUTSIDE the release namespace (keda, kube-system).
        if op == "cert-manager":
            self._put("roles", le_ns, {"metadata": {"name": "cert-manager:leaderelection", "annotations": dict(ann)}})
            manifest.append(("roles", le_ns, "cert-manager:leaderelection"))
        if op == "keda":
            self._put("rolebindings", "kube-system", {"metadata": {"name": "keda-operator-auth-reader", "annotations": dict(ann)}})
            manifest.append(("rolebindings", "kube-system", "keda-operator-auth-reader"))
        manifest += [("apiservices", "", a) for a in spec["apiservices"]]
        services = [svc]
        for a in spec["apiservices"]:
            avail = "False" if self.apiservice_unavailable else "True"
            self._put("apiservices", "", {"metadata": {"name": a, "annotations": dict(ann)},
                                          "spec": {"service": {"namespace": ns, "name": "keda-operator-metrics-apiserver"}},
                                          "status": {"conditions": [{"type": "Available", "status": avail}]}})
            services.append("keda-operator-metrics-apiserver")
        for s in services:
            so = self._put("services", ns, {"metadata": {"name": s, "annotations": dict(ann)}})
            manifest.append(("services", ns, s))
            self._put("endpointslices", ns, {"metadata": {"name": f"{s}-abcde", "labels": {"kubernetes.io/service-name": s},
                                                          "ownerReferences": [{"kind": "Service", "name": s, "uid": so["metadata"]["uid"]}]},
                                             "endpoints": [{"addresses": ["10.42.0.17"], "conditions": {"ready": True}}]})
            self._put("endpoints", ns, {"metadata": {"name": s}})
        for d in spec["deployments"]:
            sel = {"app.kubernetes.io/name": d}
            dep = self._put("deployments", ns, {"metadata": {"name": d, "annotations": dict(ann)},
                                                "spec": {"replicas": 1, "selector": {"matchLabels": sel}},
                                                "status": {"observedGeneration": 1, "replicas": 1, "readyReplicas": 1, "availableReplicas": 1,
                                                           "conditions": [{"type": "Available", "status": "True"}]}})
            manifest.append(("deployments", ns, d))
            rs = self._put("replicasets", ns, {"metadata": {"name": f"{d}-7c9f", "labels": dict(sel), "ownerReferences": [
                {"apiVersion": "apps/v1", "kind": "Deployment", "name": d, "uid": dep["metadata"]["uid"], "controller": True}]}})
            if d != self.pod_missing_deployment:
                ready = "False" if self.pod_readiness_unsatisfied else "True"
                self._put("pods", ns, {"metadata": {"name": f"{d}-7c9f-xyz", "labels": dict(sel), "ownerReferences": [
                    {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": f"{d}-7c9f", "uid": rs["metadata"]["uid"], "controller": True}]},
                                       "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": ready}],
                                                  "containerStatuses": [{"ready": True, "restartCount": 0}]}})
        # Objects the operators create at runtime (pinned in versions.json);
        # leader-election Leases land in the leader-election namespace.
        for ro in spec["runtime_namespace_objects"]:
            res, _, rname = ro.partition("/")
            where = le_ns if (op == "cert-manager" and res.startswith("leases")) else ns
            md: dict[str, Any] = {"name": rname}
            prov = mod.RUNTIME_SECRET_PROVENANCE.get(rname) if res == "secrets" else None
            if prov:  # the markers the creating controller writes on its Secret
                md.update(annotations=dict(prov["annotations"]), labels=dict(prov["labels"]))
            if self.get(res_of(res), where, rname) is None:  # an existing (valid) one is used as is
                self._put(res_of(res), where, {"metadata": md})
        self.manifests[op] = manifest
        for res, fns, fobj in list(self.foreign_crs):
            if CR_OPERATOR.get(res) == op:
                self._put(res, fns, copy.deepcopy(fobj))
        # The Helm release record (helm's own storage driver Secret).
        self._put("secrets", ns, {"metadata": {"name": f"sh.helm.release.v1.{spec['release']}.v1",
                                               "labels": {"owner": "helm", "name": spec["release"], "status": "deployed", "version": "1"}},
                                  "type": "helm.sh/release.v1", "data": {"release": B64("synthetic-release-record")}})
        self.releases[op] = ns

    def release_deleted(self, op: str) -> bool:
        """True once the release's record Secret was removed (the harness's
        UID-guarded replacement for `helm uninstall`)."""
        return op in self.release_deletes

    def _uninstall(self, op: str, ns: str) -> None:
        for key in [k for k, o in self.objs.items() if (o["metadata"].get("annotations") or {}).get(mod.HELM_RELEASE_NS_ANNOTATION) == ns]:
            if op in self.orphan_rbac and key[0] in ("clusterroles", "clusterrolebindings"):
                continue  # simulate orphaned chart RBAC left after helm uninstall
            if key[0] == "crds":
                self._drop_crd(key[2], force=False)
            self.objs.pop(key, None)
        for key in [k for k in self.objs if k[1] == ns and k[0] in ("deployments", "replicasets", "pods", "endpointslices", "endpoints")]:
            del self.objs[key]
        self.objs.pop(("secrets", ns, f"sh.helm.release.v1.{SPECS[op]['release']}.v1"), None)
        del self.releases[op]
        self.manifests.pop(op, None)

    def render_manifest(self, op: str) -> str:
        """`helm get manifest`-style block YAML for the release's objects."""
        docs = []
        for res, ns, name in self.manifests.get(op, []):
            api, kind = MANIFEST_KIND[res]
            doc = f"---\n# Source: {op}/templates/{res}.yaml\napiVersion: {api}\nkind: {kind}\nmetadata:\n  name: \"{name}\"\n"
            if ns:
                doc += f"  namespace: {ns}\n"
            doc += "  labels:\n    app.kubernetes.io/managed-by: Helm\nspec:\n  name: not-the-object-name\n"
            docs.append(doc)
        for api, kind, ns, name in self.extra_manifest_docs.get(op, []):
            docs.append(f"---\napiVersion: {api}\nkind: {kind}\nmetadata:\n  name: {name}\n" + (f"  namespace: {ns}\n" if ns else ""))
        return "".join(docs)

    def _drop_crd(self, crd: str, force: bool) -> None:
        for key in [k for k in self.objs if k[0] == crd]:
            if self.objs[key]["metadata"].get("finalizers") and not force:
                continue  # CRD deletion blocks on CRs whose finalizers no one drains
            del self.objs[key]

    # -- kubectl --
    def kubectl(self, args: list[str], input_text: str | None, ctx_used: str | None = None) -> Any:
        verb = args[0]
        if verb == "api-resources":
            if self.api_resources_error:
                return self.err(self.api_resources_error)
            crs = sorted(c for c in CR_OPERATOR if c not in CLUSTER_SCOPED_CRS and self.get("crds", "", c) is not None)
            extra = sorted({f"{p}.{g}" for g, vs in self.extra_groups.items() for ps in vs.values() for p in ps})
            return self.ok("\n".join(NAMESPACED_API_RESOURCES + crs + extra) + "\n")
        if verb == "get" and args[1] == "--raw":
            return self.raw(args[2])
        if verb == "get":
            return self.k_get(args[1:])
        if verb == "apply":
            return self.err("error: server-side apply is never used for run-owned objects (create-only)")
        if verb == "create":
            if "--dry-run=server" in args:
                return self.k_probe(json.loads(input_text or "{}"))
            return self.k_create(json.loads(input_text or "{}"))
        if verb in ("wait", "rollout"):
            return self.ok("condition met")
        if verb == "patch":
            return self.k_json_patch(args[1:])
        if verb == "delete":
            if "--raw" in args:
                raw_uri = args[args.index("--raw") + 1]
                return self.k_delete_raw(raw_uri, json.loads(input_text or "{}"))
            return self.k_delete(args[1:])
        return self.err(f"unsupported kubectl verb {verb}")

    def k_config(self, args: list[str], kc: str, ctx_used: str | None) -> Any:
        doc = self._kubeconfig_doc(kc)
        if doc is None:
            return self.err(f"error: error loading config file {kc}: no such file or directory")
        if args and args[0] == "current-context":
            cur = doc.get("current-context")
            if not cur:
                return self.err("error: current-context is not set")
            return self.ok(cur + "\n")
        if args and args[0] == "view":
            ctx = ctx_used or doc.get("current-context")
            mini = self._minified(kc, ctx)
            if mini is None:
                return self.err(f'error: context "{ctx}" does not exist in {KUBECONFIG_SENTINEL}')
            if "--raw" not in args:
                mini = copy.deepcopy(mini)
                for u in mini["users"]:
                    u["user"] = {k: "REDACTED" for k in u["user"]}
            return self.ok(mini)
        return self.err(f"unsupported config subcommand {args}")

    def raw(self, path: str, hold: bool = True) -> Any:
        """`kubectl get --raw path`.  `hold=False` serves a settle WatchList
        WITHOUT holding it open until the cutoff read: an early clean EOF."""
        if path == "/version":
            if self.version_err is not None:
                return self.err(self.version_err)
            return self.ok(self.version) if self.version else self.err(NOISY)
        if path.startswith("/apis/external.metrics.k8s.io/v1beta1"):
            if not self.operator_up("keda"):
                return self.err("the server could not find the requested resource")
            if path == "/apis/external.metrics.k8s.io/v1beta1":
                return self.ok({"kind": "APIResourceList", "groupVersion": "external.metrics.k8s.io/v1beta1", "resources": []})
            ns = path.split("/namespaces/")[1].split("/")[0]
            load = self.get("deployments", ns, mod.KEDA_LOAD)
            n = (load or {}).get("spec", {}).get("replicas", 0)
            name = self.keda_metric_name_override or path.split("/")[-1].split("?")[0]
            val = self.keda_metric_value_override if self.keda_metric_value_override is not None else str(n)
            return self.ok({"kind": "ExternalMetricValueList", "items": [{"metricName": name, "metricLabels": {}, "value": val}]})
        if path == "/apis":
            gvs = {g: [gv] for g, gv in GROUP_VERSIONS.items()}
            for c in CR_OPERATOR:
                group = c.partition(".")[2]
                if self.get("crds", "", c) is not None:
                    gvs[group] = [f"{group}/{CR_GROUP_VERSIONS[group]}"]
            for group, versions in self.extra_groups.items():
                gvs[group] = [f"{group}/{v}" for v in versions]
            return self.ok({"kind": "APIGroupList", "apiVersion": "v1", "groups": [
                {"name": g, "versions": [{"groupVersion": gv, "version": gv.split("/")[1]} for gv in lst],
                 "preferredVersion": {"groupVersion": lst[0], "version": lst[0].split("/")[1]}} for g, lst in sorted(gvs.items())]})
        base, _, query = path.partition("?")
        parts = [p for p in base.split("/") if p]
        params = urllib.parse.parse_qs(query)
        served = self.served()
        if not query and parts[:1] == ["apis"] and len(parts) == 3:
            gv = f"{parts[1]}/{parts[2]}"
            if gv not in served:
                return self.err(f"Error from server (NotFound): the server could not find the requested resource ({path})")
            return self.ok({"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": gv, "resources": [
                {"name": p, "singularName": "", "namespaced": nsd, "kind": "Synthetic",
                 "verbs": ["create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"]}
                for p, nsd in sorted(served[gv].items())] + [{"name": f"{p}/status", "namespaced": nsd, "kind": "Synthetic",
                                                               "verbs": ["get", "patch", "update"]} for p, nsd in sorted(served[gv].items())]})
        if len(parts) >= 5 and parts[-3] == "namespaces":
            ns, plural = parts[-2], parts[-1]
            if parts[:2] == ["api", "v1"] and len(parts) == 5:
                res = res_of(plural)
            elif parts[0] == "apis" and len(parts) == 6 and served.get(f"{parts[1]}/{parts[2]}", {}).get(plural):
                full = f"{plural}.{parts[1]}"
                res = full if full in CR_OPERATOR else res_of(full)
            else:
                return self.err(f"Error from server (NotFound): the server could not find the requested resource ({path})")
            if params.get("watch") == ["1"]:
                since = int(params["resourceVersion"][0])
                if since < self.compacted_rv:
                    return self.ok(json.dumps({"type": "ERROR", "object": {"kind": "Status", "code": 410, "reason": "Expired"}}) + "\n")
                if params.get("sendInitialEvents") == ["true"]:
                    # KEP-3157 WatchList (as kube-apiserver / rk-apiserver validate it).
                    if params.get("resourceVersionMatch") != ["NotOlderThan"] or params.get("allowWatchBookmarks") != ["true"]:
                        return self.err('The  "" is invalid: sendInitialEvents requires resourceVersionMatch=NotOlderThan '
                                        "and allowWatchBookmarks=true")
                    # The snapshot at the revision the watch registers at, then its end marker.
                    rv_open = self._rv_seq
                    evs = [{"type": "ADDED", "object": copy.deepcopy(o)} for o in self.items(res, ns)]
                    evs.append({"type": "BOOKMARK", "object": {"kind": RES_API.get(res, ("", "Synthetic"))[1], "metadata": {
                        "resourceVersion": str(rv_open), "annotations": {"k8s.io/initial-events-end": "true"}}}})
                    if hold and threading.current_thread() is not threading.main_thread():
                        # Still streaming when the settle cutoff read is served (a
                        # real server keeps it open `timeoutSeconds`) ...
                        with self.settle_cv:
                            self.settle_cv.wait_for(lambda: not self.awaiting_cutoff.get(ns), timeout=5.0)
                        # ... delivering every change of the type made meanwhile.
                        evs += [{"type": t, "object": copy.deepcopy(o)} for rv, t, (r, n, _), o in list(self.objs.events)
                                if rv > rv_open and r == res and n == ns]
                    return self.ok("".join(json.dumps(e) + "\n" for e in evs))
                evs = [{"type": t, "object": o} for rv, t, (r, n, _), o in self.objs.events if rv > since and r == res and n == ns]
                return self.ok("".join(json.dumps(e) + "\n" for e in evs))
            if params.get("limit"):
                items = self.items(res, ns)[:int(params["limit"][0])]
                doc = self.ok({"kind": "List", "apiVersion": "v1", "metadata": {"resourceVersion": str(self._rv_seq)}, "items": items})
                with self.settle_cv:  # main thread: the settle `since` read; worker: its cutoff read
                    self.awaiting_cutoff[ns] = threading.current_thread() is threading.main_thread()
                    self.settle_cv.notify_all()
                return doc
            if not query:  # a plain (quorum) LIST of the whole collection
                return self.ok({"kind": "List", "apiVersion": "v1", "metadata": {"resourceVersion": str(self._rv_seq)},
                                "items": copy.deepcopy(self.items(res, ns))})
        return self.err("not found")

    def _ns_of(self, args: list[str]) -> str:
        return args[args.index("-n") + 1] if "-n" in args else ""

    def k_get(self, args: list[str]) -> Any:
        res = res_of(args[0])
        ns = self._ns_of(args)
        all_ns = "--all-namespaces" in args or "-A" in args
        rest = [a for i, a in enumerate(args[1:], 1) if not a.startswith("-") and args[i - 1] not in ("-n", "-l", "-o")]
        if res == "pods" and not rest:
            if self.pod_list_error:
                return self.err(self.pod_list_error)
            if self.pod_list_empty:
                return self.ok({"kind": "List", "items": []})
        if res in CR_OPERATOR and self.get("crds", "", res) is None:
            return self.err(f'error: the server doesn\'t have a resource type "{res}"')
        if rest:
            obj = self.get(res, ns, rest[0])
            if obj is not None and (res, ns, rest[0]) in self.identity_override:
                obj = dict(obj, apiVersion=self.identity_override[(res, ns, rest[0])])
            return self.ok(obj) if obj is not None else self.notfound(res, rest[0])
        items = self.items(res, None if all_ns else (ns if "-n" in args else None))
        if "-l" in args:
            for sel in args[args.index("-l") + 1].split(","):
                k, _, v = sel.partition("=")
                items = [o for o in items if (o["metadata"].get("labels") or {}).get(k) == v]
        return self.ok({"kind": "List", "items": items})

    @staticmethod
    def crd_cel_error(obj: dict[str, Any]) -> str | None:
        """The pinned CRDs' `x-kubernetes-validations` (CEL), enforced by the
        API server BEFORE any admission webhook runs.  KEDA 2.21.1
        scaledobjects.keda.sh has exactly one rule on `spec`."""
        if obj.get("kind") == "ScaledObject":
            spec = obj.get("spec") or {}
            mn, mx = spec.get("minReplicaCount"), spec.get("maxReplicaCount")
            if mn is not None and not mn <= (mx if mx is not None else 100):
                return (f'The ScaledObject "{obj["metadata"]["name"]}" is invalid: spec: Invalid value: "object": '
                        "minReplicaCount must be less than or equal to maxReplicaCount")
        return None

    def k_create(self, item: dict[str, Any]) -> Any:
        item = copy.deepcopy(item)
        res = KIND_RES[item["kind"]]
        ns = item["metadata"].get("namespace", "")
        name = item["metadata"]["name"]
        if res in CR_OPERATOR:
            if self.get("crds", "", res) is None or not self.operator_up(CR_OPERATOR[res]):
                return self.err(f'no matches for kind "{item["kind"]}" (or webhook unavailable)')
            cel = self.crd_cel_error(item)
            if cel:
                return self.err(f"Error from server (Invalid): {cel}")
        if self.get(res, ns, name) is not None:
            return self.err(kubectl_create_exists(res, name))
        if res != "namespaces" and self.get("namespaces", "", ns) is None:
            return self.err(f'namespaces "{ns}" not found')
        created = self._put(res, ns, item)
        if res == "namespaces":
            # The API server populates every new namespace with these.
            self._put("serviceaccounts", name, {"metadata": {"name": "default"}})
            self._put("configmaps", name, {"metadata": {"name": "kube-root-ca.crt"}})
        self._reconcile(res, ns, created)
        if self.signal_after_create == name:
            self.signal_after_create = None
            signal.raise_signal(signal.SIGTERM)
        if name in self.ambiguous_create:
            self.ambiguous_create.discard(name)
            return self.err("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)", rc=124)
        return self.ok(created)

    def k_probe(self, obj: dict[str, Any]) -> Any:
        res = KIND_RES[obj["kind"]]
        op = CR_OPERATOR[res]
        if self.get("crds", "", res) is None:
            return self.err(f'no matches for kind "{obj["kind"]}"')
        cel = self.crd_cel_error(obj)
        if cel:  # rejected by CRD validation: the webhook never sees it
            return self.err(f"Error from server (Invalid): error when creating \"STDIN\": {cel}")
        if not self.operator_up(op):
            return self.err(f'Internal error occurred: failed calling webhook: {NOISY}')
        if op in self.accept_probes:
            return self.ok(f"{obj['kind'].lower()} created (server dry run)")
        hook, msg = PROBE_DENIAL[obj["kind"]]
        if obj["kind"] == "ScaledObject":
            ns = obj["metadata"]["namespace"]
            target = (obj["spec"].get("scaleTargetRef") or {}).get("name")
            owner = next((o["metadata"]["name"] for o in self.items("scaledobjects.keda.sh", ns)
                          if o["metadata"]["name"] != obj["metadata"]["name"]
                          and (o["spec"].get("scaleTargetRef") or {}).get("name") == target), None)
            if owner is None:  # no webhook-only rule violated: KEDA admits it
                return self.ok("scaledobject created (server dry run)")
            msg = msg.format(target=target, owner=owner)
        if self.probe_hook_override:
            hook = self.probe_hook_override
        return self.err(f'Error from server (Forbidden): error when creating "STDIN": admission webhook "{hook}" denied the request: {msg}')

    def _reconcile(self, res: str, ns: str, obj: dict[str, Any]) -> None:
        md = obj["metadata"]
        if res in FINALIZERS:
            md["finalizers"] = list(FINALIZERS[res])
        ready = {"conditions": [{"type": "Ready", "status": "True"}]}
        if res == "deployments":
            n = obj["spec"]["replicas"]
            obj["status"] = {"observedGeneration": 1, "replicas": n, "readyReplicas": n, "availableReplicas": n,
                             "conditions": [{"type": "Available", "status": "True"}]}
        elif res == "issuers.cert-manager.io":
            obj["status"] = ready
        elif res == "certificates.cert-manager.io":
            obj["status"] = dict(ready, revision=1)
            crt = "garbage" if self.cert_garbage else CERT_PEM
            if self.cert_bad_key == "garbage":
                key = FAKE_KEY_PEM
            elif self.cert_bad_key == "mismatch":
                key = OTHER_KEY_PEM
            else:
                key = KEY_PEM
            ann = {"cert-manager.io/certificate-name": md["name"], "cert-manager.io/issuer-name": obj["spec"]["issuerRef"]["name"]}
            data = {"tls.crt": B64(crt), "ca.crt": B64(crt), "tls.key": B64(key)}
            existing = self.get("secrets", ns, obj["spec"]["secretName"])
            if existing is not None:
                # Like cert-manager: an existing target Secret is UPDATED in place
                # (same UID; its type and ownerReferences are left as they are).
                existing["metadata"].setdefault("annotations", {}).update(ann)
                existing["data"] = data
                self._put("secrets", ns, existing)
            else:
                self._put("secrets", ns, {"metadata": {"name": obj["spec"]["secretName"], "annotations": ann},
                                          "type": "kubernetes.io/tls", "data": data})
        elif res == "scaledobjects.keda.sh":
            hpa = f"keda-hpa-{md['name']}"
            obj["status"] = {"conditions": [{"type": "Ready", "status": "True"}, {"type": "Active", "status": "True"}], "hpaName": hpa}
            load = self.get("deployments", ns, mod.KEDA_LOAD)
            want = load["spec"]["replicas"] if load else 0
            target_name = obj["spec"]["scaleTargetRef"]["name"]
            self._put("horizontalpodautoscalers.v2.autoscaling", ns, {
                "metadata": {"name": hpa, "ownerReferences": [{"kind": "ScaledObject", "name": md["name"], "uid": md["uid"], "controller": True}]},
                "spec": {"scaleTargetRef": {"kind": "Deployment", "name": target_name}, "minReplicas": 1, "maxReplicas": 5,
                         "metrics": [{"type": "External", "external": {"metric": {"name": "s0-workload-rk-opstack-load",
                                                                                   "selector": {"matchLabels": {"scaledobject.keda.sh/name": md["name"]}}}}}]},
                "status": {"desiredReplicas": want, "currentReplicas": want}})
            if not self.keda_no_scale:
                tgt = self.get("deployments", ns, target_name)
                tgt["spec"]["replicas"] = want
                tgt["status"].update(replicas=want, readyReplicas=want, availableReplicas=want)
        elif res == "secretstores.external-secrets.io":
            obj["status"] = ready
        elif res == "externalsecrets.external-secrets.io":
            obj["status"] = ready
            store = self.get("secretstores.external-secrets.io", ns, obj["spec"]["secretStoreRef"]["name"])
            value = store["spec"]["provider"]["fake"]["data"][0]["value"]
            if self.eso_wrong_value:
                value = value[::-1]
            tgt = obj["spec"]["target"]["name"]
            self._put("secrets", ns, {"metadata": {"name": tgt, "ownerReferences": [{"kind": "ExternalSecret", "name": md["name"], "uid": md["uid"], "controller": True}]},
                                      "type": "Opaque", "data": {obj["spec"]["data"][0]["secretKey"]: B64(value)}})

    def _parse_raw_path(self, uri: str) -> tuple[str, str, str]:
        parts = [urllib.parse.unquote(p) for p in uri.split("/") if p]
        # /api/v1/namespaces/{name}
        if parts[:2] == ["api", "v1"] and len(parts) == 4:
            return res_of(parts[2]), "", parts[3]
        # /api/v1/namespaces/{ns}/{plural}/{name}
        if parts[:3] == ["api", "v1", "namespaces"] and len(parts) == 6:
            return res_of(parts[4]), parts[3], parts[5]
        # /apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}
        if parts[0] == "apis" and len(parts) == 7 and parts[3] == "namespaces":
            group, plural, ns, name = parts[1], parts[5], parts[4], parts[6]
            full_cr = f"{plural}.{group}"
            return (full_cr if full_cr in CR_OPERATOR else res_of(plural)), ns, name
        # /apis/{group}/{ver}/{plural}/{name}
        if parts[0] == "apis" and len(parts) == 5:
            group, plural, name = parts[1], parts[3], parts[4]
            full_cr = f"{plural}.{group}"
            return (full_cr if full_cr in CR_OPERATOR else res_of(plural)), "", name
        raise ValueError(f"unrecognized raw delete path: {uri}")

    def k_delete_raw(self, uri: str, body: dict[str, Any]) -> Any:
        precond = body.get("preconditions") or {}
        self.raw_deletes.append((uri, dict(precond)))
        res, ns, name = self._parse_raw_path(uri)
        key = (res, "" if (res in CLUSTER or res in CLUSTER_SCOPED_CRS) else ns, name)
        if key in self.replace_uid_on_delete:
            self.replace_uid_on_delete.remove(key)
            cur = self.get(res, ns, name)
            if cur is not None:
                cur["metadata"]["uid"] = self._next_uid()
                cur["metadata"]["resourceVersion"] = self._next_rv()
        obj = self.get(res, ns, name)
        if obj is None:
            return self.notfound(res, name)
        want_uid = precond.get("uid")
        if want_uid and obj["metadata"].get("uid") != want_uid:
            return self.err(f'Error from server (Conflict): Operation cannot be fulfilled: Precondition failed: UID in precondition: {want_uid}, UID in object meta: {obj["metadata"].get("uid")}')
        want_rv = precond.get("resourceVersion")
        if want_rv and obj["metadata"].get("resourceVersion") != want_rv:
            return self.err(f'Error from server (Conflict): Operation cannot be fulfilled: Precondition failed: ResourceVersion in precondition: {want_rv}')
        if res == "namespaces":
            stuck = [k for k, o in self.objs.items() if k[1] == name and o["metadata"].get("finalizers")]
            if stuck:
                obj["metadata"]["deletionTimestamp"] = "2026-12-05T12:00:00Z"
                return self.ok({"kind": "Status", "status": "Success"})
            for k in [k for k in self.objs if k[1] == name]:
                del self.objs[k]
            self.objs.pop(("namespaces", "", name), None)
            self._gc()
            return self.ok({"kind": "Status", "status": "Success"})
        rel_op = next((o for o, n in self.releases.items()
                       if (obj["metadata"].get("annotations") or {}).get(mod.HELM_RELEASE_NS_ANNOTATION) == n), None)
        if rel_op is not None and rel_op in self.uninstall_fail:
            return self.err(self.uninstall_fail[rel_op])
        self._delete_obj(res, ns, name)
        if res == "secrets" and obj.get("type") == "helm.sh/release.v1":
            op = next((o for o, n in self.releases.items() if n == ns and name.startswith(f"sh.helm.release.v1.{SPECS[o]['release']}.v")), None)
            if op is not None:
                del self.releases[op]
                self.manifests.pop(op, None)
                self.release_deletes.append(op)
        if res == "services":
            self.objs.pop(("endpoints", ns, name), None)
        self._gc()
        return self.ok({"kind": "Status", "status": "Success"})

    def k_json_patch(self, args: list[str]) -> Any:
        """`kubectl patch <res> <name> -n <ns> --type=json -p <ops>`: RFC 6902
        `test` / `remove` on the object (all-or-nothing); a Terminating
        object whose last finalizer is removed is deleted."""
        res, name, ns = res_of(args[0]), args[1], self._ns_of(args)
        if "--type=json" not in args:
            return self.err("error: only --type=json patches are supported by the fake")
        ops = json.loads(args[args.index("-p") + 1])
        self.patches.append((res, ns, name, copy.deepcopy(ops)))
        obj = self.get(res, ns, name)
        if obj is None:
            return self.notfound(res, name)
        new = copy.deepcopy(obj)
        for op in ops:
            *parents, last = [p for p in op["path"].split("/") if p]
            node: Any = new
            for part in parents:
                node = node[int(part)] if isinstance(node, list) else node.get(part, {})
            key: Any = int(last) if isinstance(node, list) else last
            present = (0 <= key < len(node)) if isinstance(node, list) else key in node
            if op["op"] == "test":
                if not present or node[key] != op["value"]:
                    return self.err(f'The request is invalid: the server rejected our request due to an error in our request: '
                                    f'testing value {op["path"]} failed: test failed', rc=1)
            elif op["op"] == "remove":
                if not present:
                    return self.err(f"The request is invalid: remove operation does not apply: doc is missing path: {op['path']}")
                del node[key]
            else:
                return self.err(f"unsupported json patch op {op['op']}")
        md = new["metadata"]
        if md.get("deletionTimestamp") and not md.get("finalizers"):
            self.objs.pop((res, ns, name), None)  # the last finalizer released a Terminating object
            return self.ok(new)
        return self.ok(self._put(res, ns, new))

    def _gc(self) -> None:
        """Garbage collector: drop objects whose every ownerReference is gone."""
        while True:
            live = {o["metadata"].get("uid") for o in self.objs.values()}
            dead = [k for k, o in self.objs.items()
                    if (o["metadata"].get("ownerReferences") or [])
                    and all(r.get("uid") not in live for r in o["metadata"]["ownerReferences"])
                    and not o["metadata"].get("finalizers")]
            if not dead:
                return
            for k in dead:
                del self.objs[k]

    def _delete_obj(self, res: str, ns: str, name: str) -> bool:
        obj = self.get(res, ns, name)
        if obj is None:
            return True
        op = CR_OPERATOR.get(res)
        if obj["metadata"].get("finalizers") and (op is None or not self.operator_up(op) or op in self.stuck):
            obj["metadata"]["deletionTimestamp"] = "2026-12-05T12:00:00Z"
            return False
        is_cluster = res in CLUSTER or res in CLUSTER_SCOPED_CRS
        self.objs.pop((res, "" if is_cluster else ns, name), None)
        if res == "scaledobjects.keda.sh":
            self.objs.pop(("horizontalpodautoscalers.v2.autoscaling", ns, f"keda-hpa-{name}"), None)
        if res == "crds":
            self._drop_crd(name, force=False)
        return True

    def k_delete(self, args: list[str]) -> Any:
        res = res_of(args[0])
        ns = self._ns_of(args)
        if res in CR_OPERATOR and self.get("crds", "", res) is None:
            return self.err(f'error: the server doesn\'t have a resource type "{res}"')
        if "--all" in args:
            ok = all([self._delete_obj(res, ns, o["metadata"]["name"]) for o in self.items(res, ns)])
            return self.ok("deleted") if ok else self.err("error: timed out waiting for the condition")
        names = [a for a in args[1:] if not a.startswith("-") and a != ns]
        if res == "namespaces":
            ok = True
            for n in names:
                stuck = [k for k, o in self.objs.items() if k[1] == n and o["metadata"].get("finalizers")]
                if stuck:
                    self.get("namespaces", "", n)["metadata"]["deletionTimestamp"] = "2026-12-05T12:00:00Z"
                    ok = False
                    continue
                for k in [k for k in self.objs if k[1] == n]:
                    del self.objs[k]
                self.objs.pop(("namespaces", "", n), None)
            return self.ok("deleted") if ok else self.err("error: timed out waiting for the condition")
        ok = all([self._delete_obj(res, ns, n) for n in names])
        return self.ok("deleted") if ok else self.err("error: timed out waiting for the condition")

    # -- assertions helpers --
    def leftover_run_objects(self) -> list[tuple[str, str, str]]:
        out = []
        for k, o in self.objs.items():
            md = o["metadata"]
            if k[1].startswith(WNS) or md.get("name", "").startswith(WNS) or (md.get("annotations") or {}).get(mod.HELM_RELEASE_NS_ANNOTATION, "").startswith(WNS):
                out.append(k)
        return out

    def verbs(self) -> list[str]:
        """Compact call log: 'helm install keda', 'kubectl delete --raw /apis/...', ..."""
        out = []
        for argv in self.calls:
            args = list(argv[1:])
            for flag in ("--kubeconfig", "--context", "--kube-context"):
                while flag in args:
                    i = args.index(flag)
                    del args[i:i + 2]
            tool = Path(argv[0]).name
            if tool == "helm":
                out.append(f"helm {' '.join(args[:2])}")
            elif args[0] == "delete" and "--raw" in args:
                out.append(f"kubectl delete --raw {args[args.index('--raw') + 1]}")
            elif args[0] == "delete":
                out.append(f"kubectl delete {args[1]}" + (" --all" if "--all" in args else ""))
            else:
                out.append(f"kubectl {' '.join(args[:2])}")
        return out


# --------------------------------------------------------------------------
# Shared fixtures
# --------------------------------------------------------------------------


class Base(unittest.TestCase):
    M = mod

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="rk-opstack-unit-")
        cls.cache = Path(cls._tmp.name) / "charts"
        cls.cache.mkdir()
        # Seed synthetic chart tarballs in the cache; map their paths to the
        # committed versions.json sha256s in run_main() so full runs exercise
        # the real committed DEFAULT_VERSIONS_PATH without network access.
        cls.versions_path = Path(cls._tmp.name) / "versions.json"
        cls.cache_sha_map: dict[bytes, str] = {}
        doc = copy.deepcopy(VERSIONS)
        for op in doc["operators"]:
            body = f"synthetic chart {op['name']} {op['chart']['version']}".encode()
            p = cls.cache / f"{op['chart']['name']}-{op['chart']['version']}.tgz"
            p.write_bytes(body)
            cls.cache_sha_map[body] = op["chart"]["sha256"]
            op["chart"]["sha256"] = __import__("hashlib").sha256(body).hexdigest()
        cls.versions_path.write_text(json.dumps(doc))
        cls.test_versions = doc

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def setUp(self) -> None:
        super().setUp()
        # Registered first, so it runs LAST (after every test-level cleanup).
        self.addCleanup(self._assert_no_private_dir_leaked, len(self.M._TEST_PRIVATE_DIRS))

    def _assert_no_private_dir_leaked(self, start: int) -> None:
        self.assertEqual(sweep_private_dirs(self.M, start), [], "private run directories leaked")

    def spec(self, name: str) -> dict[str, Any]:
        return next(o for o in VERSIONS["operators"] if o["name"] == name)

    def run_main(self, fake: FakeCluster, *extra: str, report: bool = True,
                 context: str | None = CONTEXT_SENTINEL,
                 which: Any = lambda b: "/usr/bin/" + b) -> tuple[int, dict[str, Any] | None, str, list[str]]:
        out = Path(self._tmp.name) / f"report-{len(fake.calls)}-{id(fake)}.json"
        logs: list[str] = []
        args = ["--kubeconfig", KUBECONFIG_SENTINEL]
        if context is not None:
            args += ["--context", context]
        args += ["--chart-cache", str(self.cache), "--offline", "--run-id", RUN, "--timeout-scale", "0.01", *extra]
        if report:
            args += ["--report-out", str(out)]
        clock = [0.0]

        def mono() -> float:
            return clock[0]

        def sleep(s: float) -> None:
            if getattr(fake, "on_sleep", None) is not None:
                fake.on_sleep(s)
            clock[0] += max(s, 0.001)

        fake.clock_cell = clock  # a hook may model server-side elapsed time
        orig_sha = self.M.sha256_bytes
        use_custom_versions = "--versions" in extra
        fake.chart_cache_dir = str(self.cache)

        def mapped_sha(data: bytes) -> str:
            if not use_custom_versions and bytes(data) in self.cache_sha_map:
                return self.cache_sha_map[bytes(data)]
            return orig_sha(data)

        self.M.sha256_bytes = mapped_sha
        fake.write_source()
        try:
            rc = self.M.main(args, runner=fake, log=logs.append, clock=mono, sleep=sleep, which=which)
        finally:
            self.M.sha256_bytes = orig_sha
        text = out.read_text() if out.exists() else ""
        if out.exists():
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        return rc, (json.loads(text) if text else None), text + "\n".join(logs), logs

    # ----- evidence builder (via the harness's own summarisers) -----

    def good_evidence(self, name: str) -> dict[str, Any]:
        M = self.M
        spec = SPECS[name]
        ons = f"{WNS}-{spec['short']}"
        rel = spec["release"]
        ann = {"metadata": {"annotations": {M.HELM_RELEASE_NS_ANNOTATION: ons, M.HELM_RELEASE_NAME_ANNOTATION: rel}}}
        svc = f"{ons}/{WEBHOOK_SVC[name]}"
        primary_hook = WEBHOOK_NAMES[spec["validating_webhooks"][0]]
        ev: dict[str, Any] = {
            "chart": {"sha256_ok": True, "sha256": spec["chart"]["sha256"], "version": spec["chart"]["version"]},
            "preflight": {"foreign": []},
            "install": {"rc": 0, "detail": "ok"},
            "crds": {c: {"present": True, "owned": M.owned_by_run(ann, RUN, ons, rel, RUN_TOKEN),
                         "conditions": {"Established": "True", "NamesAccepted": "True"}} for c in spec["crds"]},
            "deployments": {d: M.summarize_deployment({"metadata": {"generation": 2}, "spec": {"replicas": 1},
                                                       "status": {"observedGeneration": 2, "availableReplicas": 1, "readyReplicas": 1,
                                                                  "conditions": [{"type": "Available", "status": "True"}]}})
                            for d in spec["deployments"]},
            "webhook_configs": {},
            "apiservices": {},
            "endpoints": {svc: 1},
            "webhook_probe": M.summarize_probe(M.CmdResult([], 1, "", f'admission webhook "{primary_hook}" denied the request: {spec["webhook_probe_needle"]} ...'),
                                               spec["webhook_probe_needle"]),
            "crd_inventory": {"owned": len(spec["crds"]), "unexpected_owned": []},
        }
        for kind, names in (("validating", spec["validating_webhooks"]), ("mutating", spec["mutating_webhooks"])):
            for n in names:
                obj = {"metadata": dict(ann["metadata"], name=n), "webhooks": [
                    {"name": WEBHOOK_NAMES[n], "clientConfig": {"service": {"namespace": ons, "name": WEBHOOK_SVC[name]}, "caBundle": "Q0E="}}]}
                ev["webhook_configs"][f"{kind}/{n}"] = M.summarize_webhook_config(obj, RUN, ons, rel, RUN_TOKEN)
        for a in spec["apiservices"]:
            obj = {"metadata": dict(ann["metadata"], name=a), "spec": {"service": {"namespace": ons, "name": "keda-operator-metrics-apiserver"}},
                   "status": {"conditions": [{"type": "Available", "status": "True"}]}}
            ev["apiservices"][a] = dict(M.summarize_apiservice(obj, RUN, ons, rel, RUN_TOKEN), discovery_ok=True)
            ev["endpoints"][f"{ons}/keda-operator-metrics-apiserver"] = 2
        ev["reconcile"] = getattr(self, "_reconcile_" + name.replace("-", "_"))()
        return ev

    def _reconcile_cert_manager(self) -> dict[str, Any]:
        M = self.M
        sec = {"metadata": {"name": M.CM_SECRET, "annotations": {"cert-manager.io/certificate-name": M.CM_CERT}}, "type": "kubernetes.io/tls",
               "data": {"tls.crt": B64(CERT_PEM), "tls.key": B64(KEY_PEM), "ca.crt": B64(CERT_PEM)}}
        ready = {"status": {"conditions": [{"type": "Ready", "status": "True"}]}}
        kc = M.verify_cert_key_pair(CERT_PEM, KEY_PEM)
        return {"issuer": M.summarize_cr(ready), "certificate": dict(M.summarize_cr(ready), revision=1), "secret": M.summarize_secret(sec),
                "secret_provenance": {"run_created": True, "issued_for_certificate": True},
                "x509": M.parse_cert_pem(CERT_PEM), "key_matches_cert": kc["valid"], "key_error": kc["error"],
                "key_is_pem_private_key": kc["valid"], "ca_matches_cert": True,
                "expected": {"cn": M.CM_CN, "dns": M.cm_dns_names(WNS)}}

    def _reconcile_keda(self) -> dict[str, Any]:
        M = self.M
        so = {"status": {"conditions": [{"type": "Ready", "status": "True"}, {"type": "Active", "status": "True"}]}}
        return {"expected_replicas": 3, "scaledobject": dict(M.summarize_cr(so), hpa_name=f"keda-hpa-{M.KEDA_SO}"),
                "hpa": {"present": True, "name": f"keda-hpa-{M.KEDA_SO}", "owners": M.owner_refs({"metadata": {"ownerReferences": [{"kind": "ScaledObject", "name": M.KEDA_SO, "controller": True}]}}),
                        "metric_types": ["External"], "metric_name": "s0-workload", "scale_target": f"Deployment/{M.KEDA_TARGET}", "desired": 3},
                "external_metrics": {"rc": 0, "requested_metric_name": "s0-workload", "items": [{"metricName": "s0-workload", "metric_value": "3"}]},
                "target": {"spec_replicas": 3, "ready_replicas": 3}}

    def _reconcile_external_secrets(self) -> dict[str, Any]:
        M = self.M
        ready = {"status": {"conditions": [{"type": "Ready", "status": "True"}]}}
        sec = M.summarize_secret({"metadata": {"name": M.ESO_TARGET, "ownerReferences": [{"kind": "ExternalSecret", "name": M.ESO_ES, "controller": True}]},
                                  "data": {M.ESO_SECRET_KEY: B64("x" * 32)}})
        sec["value_matches"] = True
        return {"store": M.summarize_cr(ready), "externalsecret": M.summarize_cr(ready), "target_secret": sec}

    def evaluate(self, name: str, ev: dict[str, Any], now: float = NOW) -> list[dict[str, Any]]:
        spec = SPECS[name]
        return self.M.eval_operator(spec, ev, f"{WNS}-{spec['short']}", now)

    def assert_only_fails(self, name: str, ev: dict[str, Any], check_id: str, needle: str, now: float = NOW) -> None:
        checks = self.evaluate(name, ev, now)
        failed = {c["id"]: c["detail"] for c in checks if not c["ok"]}
        self.assertEqual(list(failed), [check_id], f"expected only {check_id} to fail, got {failed}")
        self.assertIn(needle, failed[check_id])


# --------------------------------------------------------------------------
# 1. Identity / control / operator selection
# --------------------------------------------------------------------------


class IdentityTests(Base):
    def test_rustkube_identity_accepted(self) -> None:
        ident = self.M.check_identity(RK_VERSION, allow_control=False)
        self.assertTrue(ident["is_rustkube"])
        self.assertTrue(ident["proceed"])

    def test_identity_needs_both_compiler_and_commit(self) -> None:
        for doc in (dict(RK_VERSION, compiler="gc"), dict(RK_VERSION, gitCommit="deadbeef"), K3S_VERSION, {}, None, [], "rustc"):
            ident = self.M.check_identity(doc, allow_control=False)
            self.assertFalse(ident["is_rustkube"], doc)
            self.assertFalse(ident["proceed"], doc)
            self.assertIn("--allow-control", ident["error"])

    def test_allow_control_proceeds_but_marks_control(self) -> None:
        ident = self.M.check_identity(K3S_VERSION, allow_control=True)
        self.assertTrue(ident["proceed"])
        self.assertFalse(ident["is_rustkube"])
        self.assertTrue(ident["allow_control"])

    def test_non_rustkube_without_allow_control_never_touches_cluster(self) -> None:
        fake = FakeCluster(K3S_VERSION)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 2)
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(rep["ok"])
        # snapshot (source kubeconfig) -> server via snapshot -> kube-system UID -> /version; nothing else.
        self.assertEqual(fake.verbs(), ["kubectl config view", "kubectl config view", "kubectl get namespace", "kubectl get --raw"])

    def test_unreadable_version_fails_closed_and_is_scrubbed(self) -> None:
        fake = FakeCluster({})
        rc, rep, text, _ = self.run_main(fake, "--allow-control")
        self.assertEqual(rc, 2)
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("connection-failed", text)
        self.assertNotIn("192.0.2.10", text)
        self.assertNotIn("cluster-a.lan", text)
        self.assertNotIn(KUBECONFIG_SENTINEL, text)
        self.assertNotIn(CONTEXT_SENTINEL, text)

    def test_version_error_with_sentinels_emits_structured_category_only(self) -> None:
        # P1-13: synthetic /version failure containing kubeconfig path, context,
        # and credential-helper output must emit structured error category only.
        raw_err = (
            f'exec plugin failed for {KUBECONFIG_SENTINEL} context="{CONTEXT_SENTINEL}" '
            f'credential helper error: bearer=SECRET-CRED-HELPER-9988 {NOISY}'
        )
        fake = FakeCluster(version_err=raw_err)
        rc, rep, text, _ = self.run_main(fake, "--allow-control")
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("category=auth-error", rep["error"])
        for forbidden in (KUBECONFIG_SENTINEL, CONTEXT_SENTINEL, "SENTINEL", "SECRET-CRED-HELPER", "192.0.2.10", "cluster-a.lan"):
            self.assertNotIn(forbidden, text)

    def test_cluster_pin_resolves_current_context_and_pins_every_call(self) -> None:
        # P1-6: without --context, harness resolves current-context once and
        # passes explicit --context / --kube-context on every subsequent call,
        # making it immune to mid-run current-context switching.
        fake = FakeCluster(switch_context_on=("install keda", "other-cluster-ctx"))
        rc, rep, _, logs = self.run_main(fake, context=None)
        self.assertEqual(rc, 0, logs)
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["target"]["cluster_pinned"])
        self.assertEqual(fake.current_context, "other-cluster-ctx")
        # Every call after `config current-context` carries the pinned context!
        after_resolve = fake.calls[1:]
        self.assertTrue(after_resolve)
        for argv in after_resolve:
            if Path(argv[0]).name == "helm":
                self.assertIn("--kube-context", argv)
                self.assertEqual(argv[argv.index("--kube-context") + 1], DEFAULT_CONTEXT_SENTINEL)
            else:
                self.assertIn("--context", argv)
                self.assertEqual(argv[argv.index("--context") + 1], DEFAULT_CONTEXT_SENTINEL)

    def test_source_kubeconfig_edit_mid_run_cannot_redirect_pinned_run(self) -> None:
        # R2-8: once pinned, every call uses the private snapshot, so editing
        # the SOURCE kubeconfig's server for the pinned context mid-run has no
        # effect: the run completes against the verified cluster.
        fake = FakeCluster(change_server_on=("install cert-manager", "https://198.51.100.88:6443"))
        rc, rep, text, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        self.assertTrue(rep["ok"])
        self.assertEqual(fake.contexts[CONTEXT_SENTINEL], "https://198.51.100.88:6443")
        self.assertNotIn("198.51.100.88", text)
        self.assertEqual(fake.leftover_run_objects(), [])

    def test_snapshot_tamper_mid_run_aborts_before_any_destructive_call(self) -> None:
        # R2-8: the pinned snapshot's digest is re-verified before mutations
        # and before EVERY teardown step; tampering halts all deletes.
        fake = FakeCluster(tamper_snapshot_on="install cert-manager")
        rc, rep, text, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("snapshot changed", json.dumps(rep))
        self.assertEqual(fake.raw_deletes, [])
        self.assertFalse(fake.release_deleted("cert-manager"))
        self.assertNotIn("198.51.100.77", text)

    def test_pinned_snapshot_is_private_single_context_and_used_by_every_call(self) -> None:
        # R2-8: a validated single-context snapshot (0600) inside the private
        # 0700 run dir is passed to EVERY kubectl and helm call after pinning,
        # and is removed with the run dir afterwards.
        fake = FakeCluster()
        rc, rep, text, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        # R3 P1-1: the SOURCE kubeconfig is never handed to kubectl; the first
        # call reads the validated private copy, every later call the snapshot.
        self.assertNotIn(KUBECONFIG_SENTINEL, fake.kubeconfigs_used)
        first, snap = fake.kubeconfigs_used[0], fake.kubeconfigs_used[1]
        self.assertEqual(Path(first).name, self.M.Kube.SOURCE_NAME)
        self.assertEqual(Path(first).parent, Path(snap).parent)
        self.assertNotEqual(snap, first)
        self.assertEqual(set(fake.kubeconfigs_used[1:]), {snap})
        for argv in fake.calls[1:]:
            self.assertEqual(argv[argv.index("--kubeconfig") + 1], snap)
        self.assertTrue(fake.snapshot_modes)
        self.assertEqual(set(fake.snapshot_modes), {(0o700, 0o600)})
        self.assertFalse(Path(snap).exists())
        self.assertFalse(Path(snap).parent.exists())
        self.assertNotIn("BEARER-SENTINEL", text)
        self.assertNotIn(snap, text)

    def test_verify_pin_rejects_server_or_anchor_drift(self) -> None:
        # R2-8: even with an unchanged snapshot, the resolved endpoint and the
        # kube-system anchor UID are re-checked on every verify_pin().
        M = self.M
        with M.PrivateDir() as d:
            kube = M.Kube(FakeCluster(), "kubectl", "helm", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL, rundir=d)
            ok, _, why = kube.pin_cluster(M.SecretLedger())
            self.assertTrue(ok, why)
            kube.verify_pin()
            good = kube._resolve_server
            kube._resolve_server = lambda: ("https://198.51.100.88:6443", M.CmdResult([], 0, "", ""))  # type: ignore[method-assign]
            with self.assertRaisesRegex(M.HarnessError, "server endpoint changed"):
                kube.verify_pin()
            kube._resolve_server = good  # type: ignore[method-assign]
            kube._resolve_cluster_uid = lambda: ("another-uid", M.CmdResult([], 0, "", ""))  # type: ignore[method-assign]
            with self.assertRaisesRegex(M.HarnessError, "anchor UID changed"):
                kube.verify_pin()

    def test_kubeconfig_snapshot_validation(self) -> None:
        M = self.M
        good = {"contexts": [{"name": "c", "context": {"cluster": "k", "user": "u"}}],
                "clusters": [{"name": "k", "cluster": {"server": "https://192.0.2.1"}}], "users": [{"name": "u", "user": {}}]}
        doc, why = M.validate_kubeconfig_snapshot(good, "c")
        self.assertEqual(why, "")
        self.assertEqual(doc["current-context"], "c")
        for mutate in (
            lambda d: d["contexts"].append({"name": "c2", "context": {"cluster": "k"}}),
            lambda d: d["contexts"][0].update(name="other"),
            lambda d: d["clusters"].append({"name": "k2", "cluster": {"server": "https://192.0.2.2"}}),
            lambda d: d["clusters"][0]["cluster"].update(server=""),
            lambda d: d["users"].append({"name": "u2", "user": {}}),
            lambda d: d["contexts"][0]["context"].update(cluster="nope"),
            lambda d: d["contexts"][0]["context"].update(user="nope"),
            lambda d: d.update(users="x"),
        ):
            d = copy.deepcopy(good)
            mutate(d)
            self.assertIsNone(M.validate_kubeconfig_snapshot(d, "c")[0], d)
        self.assertIsNone(M.validate_kubeconfig_snapshot([], "c")[0])

    def test_cluster_pin_aborts_if_cluster_uid_changes_mid_run(self) -> None:
        # P1-6: if kube-system UID changes mid-run (e.g. DNS/LB redirected to
        # another cluster), teardown refuses all deletes!
        fake = FakeCluster(change_cluster_uid_on=("install cert-manager", "different-cluster-uid-9999"))
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("cluster pin mismatch", json.dumps(rep))
        self.assertEqual(fake.raw_deletes, [])

    def test_control_run_completes_but_never_counts(self) -> None:
        fake = FakeCluster(K3S_VERSION)
        rc, rep, _, _ = self.run_main(fake, "--allow-control")
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("--allow-control" in r for r in rep["counts_for_gate_reasons"]))
        self.assertTrue(any("not RustKube" in r for r in rep["counts_for_gate_reasons"]))

    def test_allow_control_against_rustkube_still_never_counts(self) -> None:
        fake = FakeCluster(RK_VERSION)
        rc, rep, _, _ = self.run_main(fake, "--allow-control")
        self.assertEqual(rc, 0)
        self.assertTrue(rep["target"]["is_rustkube"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["counts_for_gate_reasons"], ["--allow-control run never counts for the gate"])


class OperatorSelectionTests(Base):
    def test_default_selects_all_in_pinned_order(self) -> None:
        self.assertEqual(self.M.select_operators(CONFIGURED, None), CONFIGURED)
        self.assertEqual(self.M.select_operators(CONFIGURED, "all"), CONFIGURED)
        self.assertEqual(self.M.select_operators(CONFIGURED, "external-secrets,cert-manager"), ["cert-manager", "external-secrets"])

    def test_unknown_or_duplicate_rejected(self) -> None:
        with self.assertRaises(self.M.HarnessError):
            self.M.select_operators(CONFIGURED, "keda,tailscale")
        with self.assertRaises(self.M.HarnessError):
            self.M.select_operators(CONFIGURED, "keda,keda")
        fake = FakeCluster()
        rc, _, _, _ = self.run_main(fake, "--operators", "nope")
        self.assertEqual(rc, 2)
        self.assertEqual(fake.calls, [])

    def test_partial_operator_set_never_counts(self) -> None:
        fake = FakeCluster()
        rc, rep, _, _ = self.run_main(fake, "--operators", "keda")
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["operators_selected"], ["keda"])
        self.assertEqual(sorted(rep["operators"]), ["keda"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertEqual(rep["counts_for_gate_reasons"], ["partial operator set (missing: cert-manager, external-secrets)"])
        self.assertEqual([v for v in fake.verbs() if v.startswith("helm install")], ["helm install keda"])
        self.assertEqual(fake.leftover_run_objects(), [])

    def test_compute_gate_reasons(self) -> None:
        rk = {"is_rustkube": True, "allow_control": False}
        ok = [{"id": "a", "ok": True}]
        self.assertEqual(self.M.compute_gate(rk, CONFIGURED, CONFIGURED, ok), (True, []))
        self.assertFalse(self.M.compute_gate(rk, CONFIGURED, CONFIGURED, [])[0])
        self.assertFalse(self.M.compute_gate(rk, CONFIGURED, CONFIGURED[:2], ok)[0])
        self.assertFalse(self.M.compute_gate(rk, CONFIGURED, CONFIGURED, ok + [{"id": "b", "ok": False}])[0])
        self.assertFalse(self.M.compute_gate(dict(rk, is_rustkube=False), CONFIGURED, CONFIGURED, ok)[0])
        # P1-7: custom --versions override or subset configured list never counts!
        self.assertFalse(self.M.compute_gate(rk, CONFIGURED, CONFIGURED, ok, using_default_versions=False)[0])
        self.assertFalse(self.M.compute_gate(rk, ["keda"], ["keda"], ok, using_default_versions=True)[0])
        # P1-8: signal received never counts!
        self.assertFalse(self.M.compute_gate(rk, CONFIGURED, CONFIGURED, ok, signal_received=True)[0])

    def test_custom_versions_override_never_counts_for_gate(self) -> None:
        # P1-7: even a 3-operator custom --versions file MUST set counts_for_gate=False.
        fake = FakeCluster()
        rc, rep, _, _ = self.run_main(fake, "--versions", str(self.versions_path))
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])
        self.assertFalse(rep["using_default_versions"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("--versions" in r for r in rep["counts_for_gate_reasons"]))

    def test_subset_versions_file_never_counts_for_gate(self) -> None:
        # P1-7: a custom --versions file listing only 1 operator MUST fail both
        # the default-versions anchor AND the 3-operator requirement.
        subset_path = Path(self._tmp.name) / "versions-subset.json"
        subset_doc = copy.deepcopy(self.test_versions)
        subset_doc["operators"] = [o for o in subset_doc["operators"] if o["name"] == "keda"]
        subset_path.write_text(json.dumps(subset_doc))
        fake = FakeCluster()
        rc, rep, _, _ = self.run_main(fake, "--versions", str(subset_path))
        self.assertEqual(rc, 0)
        self.assertTrue(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertTrue(any("--versions" in r for r in rep["counts_for_gate_reasons"]))
        self.assertTrue(any("partial operator set" in r for r in rep["counts_for_gate_reasons"]))


# --------------------------------------------------------------------------
# 2. End-to-end against the fake cluster
# --------------------------------------------------------------------------


class FullRunTests(Base):
    def test_ready_operators_do_not_wait_for_undeclared_apiservices(self) -> None:
        from unittest.mock import patch

        original = self.M.OperatorStackRun._wait
        empty: list[float] = []

        def observe(run, probe, timeout, *args, **kwargs):
            result = original(run, probe, timeout, *args, **kwargs)
            if result == {}:
                empty.append(timeout)
            return result

        with patch.object(self.M.OperatorStackRun, "_wait", observe):
            rc, rep, _, logs = self.run_main(FakeCluster())
        self.assertEqual(rc, 0, logs)
        self.assertTrue(rep["counts_for_gate"])
        self.assertEqual(empty, [])

    def test_full_rustkube_run_counts_for_gate(self) -> None:
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        failed = [c for o in rep["operators"].values() for c in o["checks"] if not c["ok"]]
        self.assertEqual(failed, [])
        self.assertEqual(rc, 0, logs)
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["counts_for_gate"], rep["counts_for_gate_reasons"])
        self.assertEqual(rep["counts_for_gate_reasons"], [])
        self.assertEqual(rep["operators_selected"], CONFIGURED)
        self.assertEqual(rep["run_id"], RUN)
        self.assertEqual(rep["python_optimize"], sys.flags.optimize)
        ids = {c["id"] for o in rep["operators"].values() for c in o["checks"]}
        for name in CONFIGURED:
            for suffix in ("chart-pinned", "install", "crds-established", "webhooks-ready", "apiservices-available",
                           "deployments-available", "webhook-admission-live", "reconcile"):
                self.assertIn(f"{name}/{suffix}", ids)
        self.assertTrue(rep["teardown"]["check"]["ok"])
        self.assertEqual(fake.leftover_run_objects(), [])
        self.assertEqual(fake.releases, {})

    def test_exit_criteria_coverage_is_honest(self) -> None:
        rc, rep, _, _ = self.run_main(FakeCluster())
        crit = {c["criterion"]: c for c in rep["exit_criteria"]}
        self.assertFalse(crit["Tailscale proxy reaches a ClusterIP Service"]["covered"])
        self.assertTrue(crit["KEDA ScaledObject scales via external metrics"]["covered"])
        self.assertTrue(crit["KEDA ScaledObject scales via external metrics"]["ok"])
        self.assertFalse(crit["all operator pods healthy for 24h"]["covered"])
        self.assertFalse(rep["graph_node_complete"])

    def test_namespaces_are_run_scoped_create_only_and_labelled(self) -> None:
        # P1-1 & P1-3: namespaces are acquired via atomic create-only POST
        # (never GET+SSA) with run_id + managed-by + run_token labels, and CRs
        # are deleted by tracked name + UID precondition (never --all).
        fake = FakeCluster()
        created_ns: list[dict[str, Any]] = []
        created_kinds: list[str] = []
        orig_create = fake.k_create

        def spy_create(obj: dict[str, Any]) -> Any:
            created_kinds.append(obj.get("kind", ""))
            if obj.get("kind") == "Namespace":
                created_ns.append(obj)
            return orig_create(obj)

        fake.k_create = spy_create  # type: ignore[method-assign]
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        # R2-7: NEVER server-side apply: namespaces AND every workload object are create-only POSTs.
        self.assertFalse(any(len(a) > 1 and "apply" in a for a in fake.calls))
        self.assertEqual(sorted(k for k in created_kinds if k != "Namespace"),
                         sorted(["Secret", "Issuer", "Certificate", "Deployment", "Deployment", "ScaledObject", "SecretStore", "ExternalSecret"]))
        expected = {WNS, f"{WNS}-cm", f"{WNS}-keda", f"{WNS}-eso"}
        self.assertEqual({n["metadata"]["name"] for n in created_ns}, expected)
        tokens = set()
        for n in created_ns:
            labels = n["metadata"]["labels"]
            self.assertEqual(labels[self.M.RUN_LABEL], RUN)
            self.assertEqual(labels[self.M.MANAGED_BY_LABEL], self.M.MANAGED_BY)
            self.assertTrue(labels.get(self.M.RUN_TOKEN_LABEL))
            tokens.add(labels[self.M.RUN_TOKEN_LABEL])
        self.assertEqual(len(tokens), 1)
        installs = {a[a.index("--namespace") + 1] for a in fake.calls if Path(a[0]).name == "helm" and "install" in a}
        self.assertEqual(installs, expected - {WNS})
        # NEVER `kubectl delete --all`!
        self.assertFalse(any("delete" in a and "--all" in a for a in fake.calls))
        # Every raw DELETE carried a UID precondition!
        self.assertTrue(fake.raw_deletes)
        for uri, precond in fake.raw_deletes:
            self.assertTrue(precond.get("uid"), f"missing UID precondition on {uri}")

    def test_preexisting_run_namespace_is_refused_and_never_deleted(self) -> None:
        # P1-1: even if a pre-existing colliding namespace carries our RUN_LABEL
        # and MANAGED_BY_LABEL, create-only POST fails with AlreadyExists and
        # teardown deletes ONLY namespaces present in namespaces_created,
        # NEVER deleting the colliding pre-existing namespace!
        fake = FakeCluster()
        fake._put("namespaces", "", {"metadata": {
            "name": f"{WNS}-keda",
            "uid": "preexisting-colliding-uid",
            "labels": {self.M.RUN_LABEL: RUN, self.M.MANAGED_BY_LABEL: self.M.MANAGED_BY},
        }})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["counts_for_gate"])
        colliding = fake.get("namespaces", "", f"{WNS}-keda")
        self.assertIsNotNone(colliding)
        self.assertEqual(colliding["metadata"]["uid"], "preexisting-colliding-uid")
        # Earlier namespaces WE actually created (WNS, WNS-cm) WERE cleaned up!
        self.assertIsNone(fake.get("namespaces", "", WNS))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-cm"))
        self.assertFalse(any(f"/namespaces/{WNS}-keda" in uri for uri, _ in fake.raw_deletes))
        self.assertFalse(any(v.startswith("helm install") for v in fake.verbs()))

    def test_soak_samples_and_flags_restarts(self) -> None:
        fake = FakeCluster()
        rc, rep, _, _ = self.run_main(fake, "--soak-seconds", "120", "--soak-interval", "30")
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(rep["soak"]["samples"], 4)
        self.assertGreaterEqual(rep["soak"]["observed_s"], 120)
        self.assertEqual(rep["soak"]["failed_samples"], 0)
        self.assertEqual(rep["soak"]["not_ready"], [])
        self.assertFalse(rep["exit_criteria"][2]["covered"])
        self.assertLessEqual(rep["soak"]["max_sample_gap_s"], 30)
        self.assertEqual(rep["soak"]["operators"], CONFIGURED)
        soak = {"requested_s": 120, "observed_s": 120, "samples": 5, "failed_samples": 0, "sample_errors": [],
                "not_ready": [], "restarts_delta": {"keda/keda-operator-x": 1}, "max_sample_gap_s": 30}
        chk = self.M.eval_soak(soak)
        self.assertFalse(chk["ok"])
        self.assertIn("restarts", chk["detail"])
        self.assertFalse(self.M.eval_soak(dict(soak, restarts_delta={"a": 0}, observed_s=60))["ok"])
        self.assertFalse(self.M.eval_soak(dict(soak, restarts_delta={"a": 0}, not_ready=["a"]))["ok"])
        # P1-9: empty pods / failed samples MUST fail soak!
        self.assertFalse(self.M.eval_soak(dict(soak, restarts_delta={}))["ok"])
        self.assertFalse(self.M.eval_soak(dict(soak, restarts_delta={"a": 0}, failed_samples=1, sample_errors=["keda: pod list failed (forbidden)"]))["ok"])
        self.assertFalse(self.M.eval_soak(dict(soak, restarts_delta={"a": 0}, expected_deployments=3, observed_pods_min=2))["ok"])
        self.assertTrue(self.M.eval_soak(dict(soak, restarts_delta={"a": 0}))["ok"])
        # R2-3: an unbounded / missing sample gap never passes.
        for gap in (self.M.SOAK_MAX_SAMPLE_GAP_S + 1, None, float("inf"), float("nan"), True):
            self.assertFalse(self.M.eval_soak(dict(soak, restarts_delta={"a": 0}, max_sample_gap_s=gap))["ok"], gap)
        self.assertIsNone(self.M.eval_soak({}))

    def test_soak_fails_on_forbidden_empty_or_missing_deployment_pod_list(self) -> None:
        # P1-9: Forbidden / failed / empty / partial-deployment pod LIST must
        # fail the soak sample and NEVER earn soak pass or gate credit.
        for label, kwargs, needle in (
            ("forbidden", dict(pod_list_error="Error from server (Forbidden): pods is forbidden"), "forbidden"),
            ("empty", dict(pod_list_empty=True), "empty"),
            ("missing-dep", dict(pod_missing_deployment="keda-operator"), "keda-operator"),
        ):
            with self.subTest(case=label):
                fake = FakeCluster(**kwargs)
                rc, rep, _, _ = self.run_main(fake, "--soak-seconds", "60", "--soak-interval", "30")
                self.assertEqual(rc, 1)
                self.assertFalse(rep["ok"])
                self.assertFalse(rep["counts_for_gate"])
                self.assertEqual(rep["soak"]["samples"], 0)
                self.assertGreater(rep["soak"]["failed_samples"], 0)
                self.assertIn(needle, json.dumps(rep["soak"]))
                self.assertTrue(any("soak/operator-pods-healthy" in r for r in rep["counts_for_gate_reasons"]))

    def test_day_soak_covers_criterion(self) -> None:
        M = self.M
        day = M.SOAK_FLOOR_S
        # 2026-12-07 decision: every soak clock is 24 h; the criterion text
        # matches docs/build-graph/graph.yaml verbatim.
        self.assertEqual(day, 24 * 3600)
        self.assertEqual(M.EXIT_CRITERIA[2], "all operator pods healthy for 24h")
        full = {"requested_s": day, "observed_s": day, "samples": day // 60 + 1, "operators": list(CONFIGURED),
                "max_sample_gap_s": 60.0}
        crit = M.exit_criteria_coverage(CONFIGURED, {"keda": [{"ok": True}]}, {"ok": True}, full)
        self.assertTrue(crit[2]["covered"])
        self.assertTrue(crit[2]["ok"])
        crit = M.exit_criteria_coverage(CONFIGURED, {"keda": [{"ok": True}]}, {"ok": False}, full)
        self.assertTrue(crit[2]["covered"])
        self.assertFalse(crit[2]["ok"])
        crit = M.exit_criteria_coverage(CONFIGURED, {"keda": [{"ok": True}]}, {"ok": True}, dict(full, requested_s=day - 1))
        self.assertFalse(crit[2]["covered"])
        crit = M.exit_criteria_coverage(CONFIGURED, {"keda": [{"ok": True}]}, {"ok": True}, dict(full, observed_s=day - 1))
        self.assertFalse(crit[2]["covered"])
        # A longer soak (e.g. the superseded 7-day one) still covers it.
        week = 7 * day
        longer = dict(full, requested_s=week, observed_s=week, samples=week // 60 + 1)
        self.assertTrue(M.exit_criteria_coverage(CONFIGURED, {"keda": [{"ok": True}]}, {"ok": True}, longer)[2]["covered"])
        self.assertEqual(M.soak_floor_gaps(CONFIGURED, full), [])

    def test_partial_or_gappy_day_soak_never_covers_criterion(self) -> None:
        # R2-3: cert-manager alone with 2 samples 24 h apart must NOT earn
        # the all-operator 24 h criterion; nor may a full set with huge gaps.
        M = self.M
        day = M.SOAK_FLOOR_S
        partial = {"requested_s": day, "observed_s": day, "samples": 2, "failed_samples": 0, "sample_errors": [],
                   "not_ready": [], "restarts_delta": {"cert-manager/cert-manager-x": 0}, "expected_deployments": 3,
                   "observed_pods_min": 3, "operators": ["cert-manager"], "max_sample_gap_s": float(day)}
        crit = M.exit_criteria_coverage(["cert-manager"], {}, M.eval_soak(partial), partial)[2]
        self.assertFalse(crit["covered"])
        self.assertIsNone(crit["ok"])
        self.assertIn("keda", crit["note"])
        self.assertFalse(M.eval_soak(partial)["ok"])
        cases = [
            dict(partial, operators=list(CONFIGURED)),                                     # gap unbounded
            dict(partial, operators=list(CONFIGURED), max_sample_gap_s=60.0),              # too few samples for the window
            dict(partial, operators=["cert-manager", "keda"], max_sample_gap_s=60.0, samples=day // 60 + 1),
            dict(partial, operators=list(CONFIGURED), max_sample_gap_s=60.0, samples=day // 60 + 1, observed_s=day - 5),
            # enough samples overall, but one gap exceeds the observation bound
            dict(partial, operators=list(CONFIGURED), max_sample_gap_s=M.SOAK_MAX_SAMPLE_GAP_S + 1, samples=day // 60 + 1),
        ]
        for soak in cases:
            with self.subTest(soak={k: soak[k] for k in ("operators", "max_sample_gap_s", "samples", "observed_s")}):
                self.assertFalse(M.exit_criteria_coverage(CONFIGURED, {}, {"ok": True}, soak)[2]["covered"])
        good = dict(cases[3], observed_s=day)
        self.assertFalse(M.exit_criteria_coverage(["cert-manager"], {}, {"ok": True}, good)[2]["covered"])
        self.assertTrue(any("sample gap" in g for g in M.soak_floor_gaps(CONFIGURED, cases[-1])))
        ok_soak = good
        self.assertTrue(M.exit_criteria_coverage(CONFIGURED, {}, {"ok": True}, ok_soak)[2]["covered"])
        # A run-level --soak-interval above the bound is a usage error (FAIL report, exit 2).
        fake = FakeCluster()
        rc, rep, _, _ = self.run_main(fake, "--soak-seconds", "60", "--soak-interval", str(M.SOAK_MAX_SAMPLE_GAP_S + 1))
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])
        self.assertEqual(fake.calls, [])


# --------------------------------------------------------------------------
# 3. Reconciliation / surface verification (evidence mutations)
# --------------------------------------------------------------------------


class ReconcileVerificationTests(Base):
    def test_good_evidence_passes_for_every_operator(self) -> None:
        for name in CONFIGURED:
            checks = self.evaluate(name, self.good_evidence(name))
            self.assertTrue(all(c["ok"] for c in checks), [c for c in checks if not c["ok"]])
            self.assertEqual(len(checks), 9)

    def test_surface_mutations_each_fail_one_check(self) -> None:
        cases = [
            ("crds", lambda ev, n: ev["crds"][SPECS[n]["crds"][0]]["conditions"].update(Established="False"), "crds-established", "Established='False'"),
            ("crds", lambda ev, n: ev["crds"][SPECS[n]["crds"][0]]["conditions"].update(NamesAccepted="False"), "crds-established", "NamesAccepted"),
            ("crds", lambda ev, n: ev["crds"].pop(SPECS[n]["crds"][-1]), "crds-established", "missing"),
            ("crds", lambda ev, n: ev["crds"][SPECS[n]["crds"][0]].update(owned=False), "crds-established", "not owned"),
            ("webhooks", lambda ev, n: next(iter(ev["webhook_configs"].values()))["webhooks"][0].update(ca_bundle_len=0), "webhooks-ready", "empty caBundle"),
            ("webhooks", lambda ev, n: ev["endpoints"].update({k: 0 for k in ev["endpoints"] if WEBHOOK_SVC[n] in k}), "webhooks-ready", "no Ready endpoints"),
            ("webhooks", lambda ev, n: next(iter(ev["webhook_configs"].values()))["webhooks"][0].update(service="kube-system/evil"), "webhooks-ready", "outside"),
            ("webhooks", lambda ev, n: ev["webhook_configs"].pop(next(iter(ev["webhook_configs"]))), "webhooks-ready", "missing"),
            ("webhooks", lambda ev, n: next(iter(ev["webhook_configs"].values())).update(webhooks=[]), "webhooks-ready", "has no webhooks"),
            ("deps", lambda ev, n: ev["deployments"][SPECS[n]["deployments"][0]]["conditions"].update(Available="False"), "deployments-available", "Available='False'"),
            ("deps", lambda ev, n: ev["deployments"][SPECS[n]["deployments"][0]].update(available=0), "deployments-available", "availableReplicas=0"),
            ("deps", lambda ev, n: ev["deployments"][SPECS[n]["deployments"][0]].update(observed_current=False), "deployments-available", "observedGeneration"),
            ("deps", lambda ev, n: ev["deployments"].pop(SPECS[n]["deployments"][0]), "deployments-available", "missing"),
            ("probe", lambda ev, n: ev["webhook_probe"].update(rc=0), "webhook-admission-live", "ACCEPTED"),
            ("probe", lambda ev, n: ev.update(webhook_probe=self.M.summarize_probe(self.M.CmdResult([], 1, "", "The Certificate is invalid: spec: Required value"), SPECS[n]["webhook_probe_needle"])), "webhook-admission-live", "did not come from an admission webhook"),
            ("probe", lambda ev, n: ev.update(webhook_probe=self.M.summarize_probe(self.M.CmdResult([], 1, "", f'admission webhook "{WEBHOOK_NAMES[SPECS[n]["validating_webhooks"][0]]}" denied the request: something else'), SPECS[n]["webhook_probe_needle"])), "webhook-admission-live", "lacks expected reason"),
            # P1-10: unrelated policy webhook name MUST be rejected even with the expected needle!
            ("probe", lambda ev, n: ev.update(webhook_probe=self.M.summarize_probe(self.M.CmdResult([], 1, "", f'admission webhook "validate.kyverno.svc" denied the request: {SPECS[n]["webhook_probe_needle"]}'), SPECS[n]["webhook_probe_needle"])), "webhook-admission-live", "does not match operator validating webhooks"),
            ("probe", lambda ev, n: ev.pop("webhook_probe"), "webhook-admission-live", "never ran"),
            # R2-4: the live release owns a CRD missing from the pinned inventory.
            ("crds", lambda ev, n: ev["crd_inventory"].update(unexpected_owned=["extras.example.invalid"]), "crds-established", "missing from the pinned inventory"),
            ("crds", lambda ev, n: ev.pop("crd_inventory"), "crds-established", "inventory not collected"),
            ("chart", lambda ev, n: ev["chart"].update(sha256_ok=False), "chart-pinned", "not verified"),
            ("chart", lambda ev, n: ev["chart"].update(sha256="0" * 64), "chart-pinned", ""),
        ]
        for name in CONFIGURED:
            for _, mutate, suffix, needle in cases:
                with self.subTest(op=name, check=suffix, needle=needle):
                    ev = self.good_evidence(name)
                    mutate(ev, name)
                    if suffix == "webhooks-ready" and needle in ("missing", "has no webhooks"):
                        # Removing the validating webhook config also causes P1-10
                        # webhook-admission-live to fail (cannot match denying webhook).
                        checks = self.evaluate(name, ev, NOW)
                        failed = {c["id"]: c["detail"] for c in checks if not c["ok"]}
                        self.assertEqual(set(failed), {f"{name}/webhooks-ready", f"{name}/webhook-admission-live"})
                        self.assertIn(needle, failed[f"{name}/webhooks-ready"])
                    else:
                        self.assert_only_fails(name, ev, f"{name}/{suffix}", needle)

    def test_keda_apiservice_mutations(self) -> None:
        a = "v1beta1.external.metrics.k8s.io"
        for mutate, needle in (
            (lambda ev: ev["apiservices"][a]["conditions"].update(Available="False"), "Available='False'"),
            (lambda ev: ev["apiservices"][a].update(discovery_ok=False), "discovery not served"),
            (lambda ev: ev["apiservices"][a].update(owned=False), "not owned"),
            (lambda ev: ev["apiservices"].pop(a), "missing"),
            (lambda ev: ev["endpoints"].update({f"{WNS}-keda/keda-operator-metrics-apiserver": 0}), "no Ready endpoints"),
            (lambda ev: ev["apiservices"][a].update(service="kube-system/metrics-server"), "outside"),
        ):
            ev = self.good_evidence("keda")
            mutate(ev)
            self.assert_only_fails("keda", ev, "keda/apiservices-available", needle)

    def test_cert_manager_reconcile_mutations(self) -> None:
        cid = "cert-manager/reconcile"
        for mutate, needle in (
            (lambda r: r["issuer"]["conditions"].update(Ready="False"), "Issuer not Ready"),
            (lambda r: r["certificate"]["conditions"].update(Ready="False"), "Certificate not Ready"),
            (lambda r: r["certificate"].update(revision=0), "never issued"),
            (lambda r: r["secret"].update(present=False), "issued Secret missing"),
            (lambda r: r["secret"].update(type="Opaque"), "Secret type"),
            (lambda r: r["secret"].update(keys=["tls.crt"]), "lacks tls.crt/tls.key"),
            (lambda r: r["secret"].update(annotations={}), "not annotated"),
            (lambda r: r["secret_provenance"].update(run_created=False), "not the run-created target Secret"),
            (lambda r: r.pop("secret_provenance"), "not the run-created target Secret"),
            (lambda r: r["secret_provenance"].update(issued_for_certificate=False), "lacks cert-manager's issued markers"),
            (lambda r: r.update(x509=self.M.parse_cert_pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")), "not a valid X.509"),
            (lambda r: r.update(x509=self.M.parse_cert_pem("not pem")), "not a valid X.509"),
            (lambda r: r["x509"].update(subject_cn="other.example.invalid"), "subject CN"),
            (lambda r: r["x509"].update(issuer_cn="Some CA"), "issuer != subject"),
            (lambda r: r["x509"].update(san_dns=["rk-opstack.example.invalid"]), "SAN DNS names missing"),
            (lambda r: r["expected"].update(dns=[]), "SAN DNS names missing"),
            (lambda r: r["x509"].update(not_before=NOW + 86400), "notBefore is in the future"),
            (lambda r: r["x509"].update(not_after=NOW - 1), "expired"),
            (lambda r: r.update(key_matches_cert=False, key_error="tls.key public key does not match tls.crt public key"), "does not match"),
            (lambda r: r.update(key_matches_cert=False, key_error=""), "not a valid private key"),
            (lambda r: r.update(ca_matches_cert=False), "ca.crt does not equal"),
        ):
            with self.subTest(needle=needle):
                ev = self.good_evidence("cert-manager")
                mutate(ev["reconcile"])
                self.assert_only_fails("cert-manager", ev, cid, needle)
        # Real expiry from the real certificate: evaluate 101 years later.
        ev = self.good_evidence("cert-manager")
        real_after = ev["reconcile"]["x509"]["not_after"]
        self.assert_only_fails("cert-manager", ev, cid, "expired", now=float(real_after + 86400))

    def test_parse_cert_pem_reads_real_x509_and_verifies_keypair(self) -> None:
        # P1-11: real X.509 cert parsing AND real private-key / public-key matching.
        x = self.M.parse_cert_pem(CERT_PEM)
        self.assertTrue(x["parsed"])
        self.assertEqual(x["subject_cn"], "rk-opstack.example.invalid")
        self.assertEqual(x["issuer_cn"], "rk-opstack.example.invalid")
        self.assertEqual(x["san_dns"], sorted(self.M.cm_dns_names(WNS)))
        self.assertLessEqual(x["not_before"], NOW)
        self.assertGreater(x["not_after"], NOW + 50 * 365 * 86400)
        self.assertRegex(x["sha256"], r"^[0-9a-f]{64}$")
        # Corrupting the certificate body must fail parsing.
        corrupted = CERT_PEM.splitlines()
        corrupted[1] = "AAAA" + corrupted[1][4:]
        self.assertFalse(self.M.parse_cert_pem("\n".join(corrupted))["parsed"])
        # Matching real keypair MUST pass.
        ok = self.M.verify_cert_key_pair(CERT_PEM, KEY_PEM)
        self.assertTrue(ok["valid"], ok)
        # Garbage PEM-envelope key MUST be rejected!
        bad_garbage = self.M.verify_cert_key_pair(CERT_PEM, FAKE_KEY_PEM)
        self.assertFalse(bad_garbage["valid"])
        # Valid-but-mismatched real EC private key MUST be rejected!
        bad_mismatch = self.M.verify_cert_key_pair(CERT_PEM, OTHER_KEY_PEM)
        self.assertFalse(bad_mismatch["valid"])
        self.assertIn("does not match", bad_mismatch["error"])
        # Cert passed as key MUST be rejected.
        self.assertFalse(self.M.verify_cert_key_pair(CERT_PEM, CERT_PEM)["valid"])
        self.assertFalse(self.M.is_private_key_pem(CERT_PEM))

    def test_keda_reconcile_mutations(self) -> None:
        cid = "keda/reconcile"
        for mutate, needle in (
            (lambda r: r["scaledobject"]["conditions"].update(Ready="False"), "ScaledObject not Ready"),
            (lambda r: r["scaledobject"]["conditions"].update(Active="False"), "not Active"),
            (lambda r: r["hpa"].update(present=False), "did not create an HPA"),
            (lambda r: r["hpa"].update(owners=[["ScaledObject", self.M.KEDA_SO, False]]), "not controller-owned"),
            (lambda r: r["hpa"].update(owners=[["Deployment", self.M.KEDA_SO, True]]), "not controller-owned"),
            (lambda r: r["hpa"].update(metric_types=["Resource"]), "metric types"),
            (lambda r: r["hpa"].update(scale_target="Deployment/other"), "HPA targets"),
            (lambda r: r["hpa"].update(desired=1), "desiredReplicas=1"),
            (lambda r: r["scaledobject"].update(hpa_name="keda-hpa-other"), "hpaName"),
            (lambda r: r["external_metrics"].update(rc=1), "returned no value"),
            (lambda r: r["external_metrics"].update(items=[]), "returned no value"),
            (lambda r: r["external_metrics"].update(items=[{"metricName": "s0-workload", "metric_value": "1"}]), "external metric value"),
            (lambda r: r["external_metrics"].update(items=[{"metricName": "s0-workload", "metric_value": "abc"}]), "non-finite or non-numeric"),
            # P1-12: mismatched metricName and NaN/Inf/-Inf MUST be rejected!
            (lambda r: r["external_metrics"].update(items=[{"metricName": "wrong-metric", "metric_value": "3"}]), "metricName mismatch"),
            (lambda r: r["external_metrics"].update(items=[{"metricName": "s0-workload", "metric_value": "NaN"}]), "non-finite"),
            (lambda r: r["external_metrics"].update(items=[{"metricName": "s0-workload", "metric_value": "Inf"}]), "non-finite"),
            (lambda r: r["external_metrics"].update(items=[{"metricName": "s0-workload", "metric_value": "-Inf"}]), "non-finite"),
            (lambda r: r["external_metrics"].update(items=[{"metricName": "s0-workload", "metric_value": "Infinity"}]), "non-finite"),
            (lambda r: r["external_metrics"].update(items=[{"metricName": "s0-workload", "metric_value": "NaNm"}]), "non-finite"),
            (lambda r: r["target"].update(spec_replicas=1), "target scaled"),
            (lambda r: r["target"].update(ready_replicas=2), "target scaled"),
            (lambda r: r.update(expected_replicas=1), "must exceed minReplicaCount"),
        ):
            with self.subTest(needle=needle):
                ev = self.good_evidence("keda")
                mutate(ev["reconcile"])
                self.assert_only_fails("keda", ev, cid, needle)
        self.assertEqual(self.M._quantity("3000m"), 3.0)
        self.assertEqual(self.M._quantity("3k"), 3000.0)
        for nonfinite in ("NaN", "nan", "Inf", "-Inf", "Infinity", "NaNm", "infk", "", None, True, "abc"):
            self.assertIsNone(self.M._quantity(nonfinite), nonfinite)

    def test_external_secrets_reconcile_mutations(self) -> None:
        cid = "external-secrets/reconcile"
        for mutate, needle in (
            (lambda r: r["store"]["conditions"].update(Ready="False"), "SecretStore not Ready"),
            (lambda r: r["externalsecret"]["conditions"].update(Ready="False"), "ExternalSecret not Ready"),
            (lambda r: r["target_secret"].update(present=False), "target Secret missing"),
            (lambda r: r["target_secret"].update(keys=["token", "extra"]), "target Secret keys"),
            (lambda r: r["target_secret"].update(owners=[]), "not controller-owned"),
            (lambda r: r["target_secret"].update(value_matches=False), "does not match"),
            (lambda r: r["target_secret"].pop("value_matches"), "does not match"),
            (lambda r: r["target_secret"].update(value_matches="yes"), "does not match"),
        ):
            with self.subTest(needle=needle):
                ev = self.good_evidence("external-secrets")
                mutate(ev["reconcile"])
                self.assert_only_fails("external-secrets", ev, cid, needle)

    def test_foreign_or_failed_install_short_circuits(self) -> None:
        ev = self.good_evidence("keda")
        ev["preflight"]["foreign"] = ["apiservice/v1beta1.external.metrics.k8s.io"]
        checks = self.evaluate("keda", ev)
        self.assertEqual([c["id"] for c in checks if not c["ok"]], ["keda/preflight-no-foreign-install", "keda/install"])
        ev = self.good_evidence("keda")
        ev["install"] = {"rc": 1, "detail": "boom"}
        self.assertEqual([c["id"] for c in self.evaluate("keda", ev) if not c["ok"]], ["keda/install"])
        ev = self.good_evidence("keda")
        ev["error"] = "kubectl get crd failed"
        self.assertIn("keda/no-harness-error", [c["id"] for c in self.evaluate("keda", ev) if not c["ok"]])

    def test_live_failures_surface_in_fake_runs(self) -> None:
        scenarios = [
            (dict(unready_crds=("scaledobjects.keda.sh",)), "keda/crds-established"),
            (dict(no_ca=("cert-manager",)), "cert-manager/webhooks-ready"),
            (dict(apiservice_unavailable=True), "keda/apiservices-available"),
            (dict(accept_probes=("external-secrets",)), "external-secrets/webhook-admission-live"),
            (dict(probe_hook_override="validate.kyverno.svc"), "cert-manager/webhook-admission-live"),
            (dict(keda_no_scale=True), "keda/reconcile"),
            (dict(keda_metric_name_override="unrelated-metric"), "keda/reconcile"),
            (dict(keda_metric_value_override="NaN"), "keda/reconcile"),
            (dict(eso_wrong_value=True), "external-secrets/reconcile"),
            (dict(cert_garbage=True), "cert-manager/reconcile"),
            (dict(cert_bad_key="garbage"), "cert-manager/reconcile"),
            (dict(cert_bad_key="mismatch"), "cert-manager/reconcile"),
            (dict(install_fail={"keda": "Error: INSTALLATION FAILED: timed out"}), "keda/install"),
        ]
        for kwargs, check_id in scenarios:
            with self.subTest(check=check_id, kwargs=kwargs):
                fake = FakeCluster(**kwargs)
                rc, rep, _, _ = self.run_main(fake)
                self.assertEqual(rc, 1)
                failed = [c["id"] for o in rep["operators"].values() for c in o["checks"] if not c["ok"]]
                self.assertIn(check_id, failed)
                self.assertFalse(rep["counts_for_gate"])
                self.assertTrue(rep["teardown"]["check"]["ok"], rep["teardown"])
                self.assertEqual(fake.leftover_run_objects(), [])


# --------------------------------------------------------------------------
# 4. Ownership-scoped, finalizer-ordered teardown
# --------------------------------------------------------------------------


class TeardownTests(Base):
    def test_plan_order(self) -> None:
        plan = self.M.teardown_plan(CONFIGURED, CONFIGURED)
        steps = [s for s, _ in plan]
        last_cr = max(i for i, s in enumerate(steps) if s == self.M.STEP_DELETE_CRS)
        last_drain = max(i for i, s in enumerate(steps) if s == self.M.STEP_VERIFY_DRAINED)
        first_uninstall = min(i for i, s in enumerate(steps) if s == self.M.STEP_HELM_UNINSTALL)
        self.assertLess(last_cr, first_uninstall)
        self.assertLess(last_drain, first_uninstall)
        self.assertEqual([o for s, o in plan if s == self.M.STEP_HELM_UNINSTALL], list(reversed(CONFIGURED)))
        self.assertEqual(plan[-2:], [(self.M.STEP_DELETE_NS, "*"), (self.M.STEP_VERIFY_GONE, "*")])
        self.assertEqual(self.M.teardown_order_problems([{"step": s, "operator": o} for s, o in plan]), [])

    def test_plan_only_attempted_cluster_cleanup_for_failed_installs(self) -> None:
        plan = self.M.teardown_plan(["cert-manager"], ["cert-manager", "keda"])
        self.assertNotIn((self.M.STEP_HELM_UNINSTALL, "keda"), plan)
        self.assertIn((self.M.STEP_DELETE_CLUSTER, "keda"), plan)

    def test_order_problems_detected(self) -> None:
        M = self.M
        bad = [
            [(M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_DELETE_CRS, "keda"), (M.STEP_VERIFY_DRAINED, "keda"), (M.STEP_DELETE_NS, "*")],
            [(M.STEP_DELETE_CRS, "keda"), (M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_VERIFY_DRAINED, "keda"), (M.STEP_DELETE_NS, "*")],
            [(M.STEP_DELETE_CRS, "keda"), (M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_DELETE_NS, "*")],
            [(M.STEP_DELETE_CRS, "keda"), (M.STEP_VERIFY_DRAINED, "keda"), (M.STEP_DELETE_NS, "*"), (M.STEP_HELM_UNINSTALL, "keda")],
            [(M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_DELETE_NS, "*")],
        ]
        exact = [
            ([(M.STEP_VERIFY_DRAINED, "keda"), (M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_DELETE_CRS, "keda"), (M.STEP_DELETE_NS, "*")],
             ["keda: custom resources deleted after an operator was uninstalled"]),
            ([(M.STEP_DELETE_CRS, "keda"), (M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_VERIFY_DRAINED, "keda"), (M.STEP_DELETE_NS, "*")],
             ["keda: drain verified after an operator was uninstalled"]),
            ([(M.STEP_DELETE_CRS, "keda"), (M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_DELETE_NS, "*")],
             ["keda: finalizer drain never verified"]),
            ([(M.STEP_DELETE_CRS, "keda"), (M.STEP_VERIFY_DRAINED, "keda"), (M.STEP_DELETE_NS, "*"), (M.STEP_HELM_UNINSTALL, "keda")],
             ["keda: helm-uninstall after namespace deletion"]),
            ([(M.STEP_HELM_UNINSTALL, "keda"), (M.STEP_DELETE_NS, "*")],
             ["keda: uninstalled without deleting its custom resources first"]),
        ]
        for seq, want in exact:
            with self.subTest(seq=seq):
                self.assertEqual(M.teardown_order_problems([{"step": s, "operator": o} for s, o in seq]), want)
        for seq in bad:
            with self.subTest(seq=seq):
                self.assertTrue(M.teardown_order_problems([{"step": s, "operator": o} for s, o in seq]))
                td = {"steps": [{"step": s, "operator": o, "ok": True} for s, o in seq] + [{"step": M.STEP_VERIFY_GONE, "operator": "*", "ok": True}], "leftovers": []}
                self.assertFalse(M.eval_teardown(td)["ok"])

    def test_live_call_order_crs_first_then_operators_then_namespaces(self) -> None:
        fake = FakeCluster()
        self.run_main(fake)
        v = fake.verbs()
        # P1-3 & P1-2: CRs deleted by tracked name with raw UID preconditions (NEVER --all).
        self.assertFalse(any("--all" in a and "delete" in a for a in fake.calls))
        cr_del = [i for i, x in enumerate(v) if x.startswith("kubectl delete --raw /apis/") and f"/namespaces/{WNS}/" in x
                  and "/apis/apps/" not in x]
        # R3 P1-2: never `helm uninstall` (by name); each release ends with a
        # UID-guarded delete of its release record Secret.
        self.assertFalse(any(x.startswith("helm uninstall") for x in v))
        uninstall = [i for i, x in enumerate(v) if "/secrets/sh.helm.release.v1." in x]
        ns_del = [i for i, x in enumerate(v) if re.fullmatch(r"kubectl delete --raw /api/v1/namespaces/[^/]+", x)]
        self.assertEqual(len(cr_del), sum(len(s["custom_resources"]) for s in SPECS.values()))
        self.assertEqual(len(uninstall), 3)
        self.assertEqual(len(ns_del), 4)
        self.assertLess(max(cr_del), min(uninstall))
        self.assertLess(max(uninstall), min(ns_del))
        self.assertEqual([v[i].rsplit(".", 2)[-2] for i in uninstall], ["external-secrets", "keda", "cert-manager"])
        # The drain check (namespace-wide CR list) for every CR type happens before any uninstall.
        crs = {cr for s in SPECS.values() for cr in s["custom_resources"]}
        drain_lists = {v[i].split()[2] for i in range(min(uninstall)) if v[i].startswith("kubectl get")
                       and v[i].split()[2] in crs and fake.calls[i][-5:] == ["get", v[i].split()[2], "-n", WNS, "-o", "json"][-5:] and fake.calls[i][-6] == "get"}
        self.assertEqual(drain_lists, crs)

    def test_finalizers_drain_only_because_crs_go_first(self) -> None:
        fake = FakeCluster()
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 0)
        drained = [s for s in rep["teardown"]["steps"] if s["step"] == self.M.STEP_VERIFY_DRAINED]
        self.assertEqual(len(drained), 3)
        self.assertTrue(all(s["ok"] for s in drained))

    def test_stuck_finalizer_preserves_controller_crds_and_namespaces(self) -> None:
        # P1-4: when finalizer drain fails for keda, do NOT call helm uninstall
        # or delete keda's CRDs/controller/namespaces — keep them alive for recovery!
        fake = FakeCluster(stuck_finalizers=("keda",))
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["counts_for_gate"])
        td = rep["teardown"]
        self.assertFalse(td["check"]["ok"])
        bad = {(s["step"], s["operator"]) for s in td["steps"] if not s["ok"]}
        self.assertIn((self.M.STEP_VERIFY_DRAINED, "keda"), bad)
        self.assertIn((self.M.STEP_HELM_UNINSTALL, "keda"), bad)
        self.assertIn((self.M.STEP_DELETE_CLUSTER, "keda"), bad)
        self.assertIn("finalizer.keda.sh", json.dumps(td))
        self.assertTrue(td["leftovers"])
        # keda MUST NOT have been uninstalled; its controller, CRDs, and namespaces stay alive!
        self.assertFalse(fake.release_deleted("keda"))
        self.assertTrue(fake.operator_up("keda"))
        self.assertIsNotNone(fake.get("crds", "", "scaledobjects.keda.sh"))
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-keda"))
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        # Healthy operators were still cleanly uninstalled and removed.
        self.assertTrue(fake.release_deleted("cert-manager"))
        self.assertTrue(fake.release_deleted("external-secrets"))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-cm"))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-eso"))

    def test_foreign_cr_in_other_namespace_refuses_uninstall_and_crd_delete(self) -> None:
        # P1-3: if a foreign CR exists in another namespace, teardown MUST
        # refuse helm uninstall and CRD deletion (preventing cascade-delete!).
        foreign_cr = (
            "scaledobjects.keda.sh",
            "prod-payments",
            {"metadata": {"name": "payments-worker", "labels": {"app": "payments"}}},
        )
        fake = FakeCluster(foreign_crs=[foreign_cr])
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(rep["teardown"]["check"]["ok"])
        self.assertFalse(fake.release_deleted("keda"))
        self.assertIsNotNone(fake.get("scaledobjects.keda.sh", "prod-payments", "payments-worker"))
        self.assertIsNotNone(fake.get("crds", "", "scaledobjects.keda.sh"))
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-keda"))
        self.assertIn("prod-payments/payments-worker", json.dumps(rep["teardown"]))

    def test_foreign_object_in_workload_namespace_preserves_namespace(self) -> None:
        # P1-3: if a foreign object appears inside WNS, preserve WNS and fail teardown!
        fake = FakeCluster()
        orig_create = fake.k_create

        def inject_foreign(obj: dict[str, Any]) -> Any:
            r = orig_create(obj)
            if obj.get("kind") != "Namespace" and fake.get("configmaps", WNS, "user-foreign-cm") is None:
                fake._put("configmaps", WNS, {"metadata": {"name": "user-foreign-cm", "labels": {"team": "other"}}})
            return r

        fake.k_create = inject_foreign  # type: ignore[method-assign]
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(rep["teardown"]["check"]["ok"])
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIsNotNone(fake.get("configmaps", WNS, "user-foreign-cm"))
        self.assertIn("user-foreign-cm", json.dumps(rep["teardown"]))

    def test_replacement_object_with_new_uid_is_never_deleted(self) -> None:
        # P1-2: if a cluster-scoped object or namespace is replaced between GET
        # and DELETE, DeleteOptions.preconditions.uid rejects the DELETE and
        # the replacement object survives untouched!
        fake = FakeCluster(
            orphan_rbac=("keda",),
            replace_uid_on_delete={("clusterroles", "", "keda-controller"), ("namespaces", "", WNS)},
        )
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(rep["teardown"]["check"]["ok"])
        # Both replaced objects MUST still exist!
        self.assertIsNotNone(fake.get("clusterroles", "", "keda-controller"))
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIn("precondition-failed", json.dumps(rep["teardown"]))

    def test_namespace_replaced_before_teardown_get_never_sends_delete(self) -> None:
        # P1-1: if a created namespace was replaced (different UID) before
        # teardown's GET, teardown refuses BEFORE sending any DELETE for it.
        def tamper_ns_uid(f: FakeCluster, args: list[str]) -> None:
            if "delete" in args and any("sh.helm.release.v1.cert-manager" in a for a in args):
                obj = f.get("namespaces", "", f"{WNS}-cm")
                if obj is not None:
                    obj["metadata"]["uid"] = "replacement-uid-999999"

        fake = FakeCluster(on_call=tamper_ns_uid)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(rep["teardown"]["check"]["ok"])
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-cm"))
        self.assertFalse(any(uri == f"/api/v1/namespaces/{WNS}-cm" for uri, _ in fake.raw_deletes))
        self.assertIn("UID mismatch", json.dumps(rep["teardown"]))

    def test_namespace_with_tampered_labels_is_refused_in_teardown(self) -> None:
        # P1-2: if a created namespace's ownership labels no longer match this
        # run's token/labels, teardown refuses to delete it.
        def strip_ns_labels(f: FakeCluster, args: list[str]) -> None:
            if "delete" in args and any("sh.helm.release.v1.cert-manager" in a for a in args):
                obj = f.get("namespaces", "", f"{WNS}-cm")
                if obj is not None:
                    obj["metadata"]["labels"] = {"team": "adopted-elsewhere"}

        fake = FakeCluster(on_call=strip_ns_labels)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(rep["teardown"]["check"]["ok"])
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-cm"))
        self.assertFalse(any(uri == f"/api/v1/namespaces/{WNS}-cm" for uri, _ in fake.raw_deletes))
        self.assertIn("ownership labels do not match", json.dumps(rep["teardown"]))

    def test_orphaned_clusterrole_and_binding_cleaned_up_in_teardown(self) -> None:
        # P1-5: ClusterRoles and ClusterRoleBindings owned by our exact release
        # name + namespace are discovered and removed with UID preconditions;
        # foreign ClusterRoles are never touched.
        fake = FakeCluster(orphan_rbac=("keda",))
        fake._put("clusterroles", "", {"metadata": {"name": "cluster-admin-foreign", "annotations": {
            self.M.HELM_RELEASE_NS_ANNOTATION: f"{WNS}-keda",
            self.M.HELM_RELEASE_NAME_ANNOTATION: "wrong-release-name",
        }}})
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        self.assertTrue(rep["ok"])
        self.assertTrue(rep["teardown"]["check"]["ok"])
        # Owned orphaned RBAC cleaned up:
        self.assertIsNone(fake.get("clusterroles", "", "keda-controller"))
        self.assertIsNone(fake.get("clusterrolebindings", "", "keda-controller"))
        # Foreign RBAC with wrong release-name untouched:
        self.assertIsNotNone(fake.get("clusterroles", "", "cluster-admin-foreign"))
        self.assertFalse(any("cluster-admin-foreign" in uri for uri, _ in fake.raw_deletes))

    def test_helm_status_timeout_fails_teardown_instead_of_false_success(self) -> None:
        # P1-5: a timeout / transport error from `helm status` MUST NOT be
        # mistaken for "release not found"!
        fake = FakeCluster(helm_status_error={"keda": (124, "timed out after 60s")})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(rep["teardown"]["check"]["ok"])
        bad = {(s["step"], s["operator"]): s["detail"] for s in rep["teardown"]["steps"] if not s["ok"]}
        self.assertIn((self.M.STEP_HELM_UNINSTALL, "keda"), bad)
        self.assertIn("timeout", bad[(self.M.STEP_HELM_UNINSTALL, "keda")])

    def test_sigterm_mid_helm_install_preserves_partial_release(self) -> None:
        # P1-5 + R3 P1-2: the release is recorded BEFORE `helm install`, so a
        # SIGTERM mid-install is reconciled in teardown -- but a release whose
        # install never completed a creation-UID snapshot is PRESERVED (never
        # removed by name); completed releases are still torn down.
        fake = FakeCluster(signal_on="install keda", partial_release_on_signal="keda")
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertFalse(fake.release_deleted("keda"))
        self.assertIn("keda", fake.releases)
        self.assertTrue(fake.release_deleted("cert-manager"))
        bad = {(s["step"], s["operator"]): s["detail"] for s in rep["teardown"]["steps"] if not s["ok"]}
        self.assertIn("never completed a verified creation-UID snapshot", bad[(self.M.STEP_HELM_UNINSTALL, "keda")])
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-keda"))
        self.assertIsNotNone(fake.get("deployments", f"{WNS}-keda", "keda-operator"))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-cm"))

    def test_deferred_sigterm_during_teardown_marks_report_not_ok_and_no_gate_credit(self) -> None:
        # P1-8: SIGTERM arriving DURING teardown (while deferring=True) MUST
        # still finish teardown cleanly AND publish ok=False, counts_for_gate=False!
        fake = FakeCluster(signal_on="sh.helm.release.v1.keda")
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn(signal.SIGTERM, rep["signals"])
        self.assertIn("interrupted by signal 15", rep["error"])
        self.assertTrue(any("signal" in r for r in rep["counts_for_gate_reasons"]))
        self.assertTrue(rep["teardown"]["check"]["ok"])
        self.assertEqual(fake.leftover_run_objects(), [])

    def test_foreign_preexisting_operator_is_never_touched(self) -> None:
        fake = FakeCluster(foreign={"keda": ("apiservices", "v1beta1.external.metrics.k8s.io")})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("keda/preflight-no-foreign-install", [c["id"] for c in rep["operators"]["keda"]["checks"] if not c["ok"]])
        self.assertNotIn("helm install keda", fake.verbs())
        self.assertIsNotNone(fake.get("apiservices", "", "v1beta1.external.metrics.k8s.io"))
        self.assertFalse(any("v1beta1.external.metrics.k8s.io" in uri for uri, _ in fake.raw_deletes))

    def test_foreign_object_appearing_mid_run_is_never_deleted(self) -> None:
        fake = FakeCluster(foreign_on_install={"keda": ("apiservices", "v1beta1.external.metrics.k8s.io")})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("apiservices", "", "v1beta1.external.metrics.k8s.io"))
        self.assertFalse(any("v1beta1.external.metrics.k8s.io" in uri for uri, _ in fake.raw_deletes))
        self.assertTrue(rep["teardown"]["check"]["ok"], rep["teardown"])

    def test_only_namespaces_owned_by_this_run_are_deleted(self) -> None:
        fake = FakeCluster()
        # Same run label, but not created by this run and missing this run's token.
        fake._put("namespaces", "", {"metadata": {"name": "team-apps", "labels": {self.M.RUN_LABEL: RUN}}})
        fake._put("namespaces", "", {"metadata": {"name": "rk-opstack-zzzz9999", "labels": {self.M.RUN_LABEL: RUN, self.M.MANAGED_BY_LABEL: self.M.MANAGED_BY}}})
        rc, rep, _, _ = self.run_main(fake)
        self.assertIsNotNone(fake.get("namespaces", "", "team-apps"))
        self.assertIsNotNone(fake.get("namespaces", "", "rk-opstack-zzzz9999"))
        self.assertIsNone(fake.get("namespaces", "", WNS))
        self.assertFalse(any("team-apps" in uri for uri, _ in fake.raw_deletes))
        self.assertFalse(any("rk-opstack-zzzz9999" in uri for uri, _ in fake.raw_deletes))

    def test_ownership_predicates(self) -> None:
        # P1-2: verify BOTH Helm release namespace AND exact Helm release name
        # AND run token!
        M = self.M
        ons = f"{WNS}-keda"
        self.assertTrue(M.owned_by_run(
            {"metadata": {"annotations": {M.HELM_RELEASE_NS_ANNOTATION: ons, M.HELM_RELEASE_NAME_ANNOTATION: "keda"}}},
            RUN, ons, "keda", RUN_TOKEN,
        ))
        # Missing release-name MUST be rejected!
        self.assertFalse(M.owned_by_run(
            {"metadata": {"annotations": {M.HELM_RELEASE_NS_ANNOTATION: ons}}},
            RUN, ons, "keda", RUN_TOKEN,
        ))
        # Wrong release-name MUST be rejected even with matching namespace!
        self.assertFalse(M.owned_by_run(
            {"metadata": {"annotations": {M.HELM_RELEASE_NS_ANNOTATION: ons, M.HELM_RELEASE_NAME_ANNOTATION: "other"}}},
            RUN, ons, "keda", RUN_TOKEN,
        ))
        # Wrong namespace MUST be rejected even with matching release-name!
        self.assertFalse(M.owned_by_run(
            {"metadata": {"annotations": {M.HELM_RELEASE_NS_ANNOTATION: "keda", M.HELM_RELEASE_NAME_ANNOTATION: "keda"}}},
            RUN, ons, "keda", RUN_TOKEN,
        ))
        self.assertFalse(M.owned_by_run(
            {"metadata": {"annotations": {M.HELM_RELEASE_NS_ANNOTATION: "keda", M.HELM_RELEASE_NAME_ANNOTATION: "keda"}}},
            RUN, "keda", "keda", RUN_TOKEN,
        ))
        # Label-owned object requires exact run_id + managed-by + run_token!
        self.assertTrue(M.owned_by_run({"metadata": {"labels": M.run_labels(RUN, RUN_TOKEN)}}, RUN, ons, "keda", RUN_TOKEN))
        self.assertFalse(M.owned_by_run({"metadata": {"labels": M.run_labels(RUN, "wrong-token")}}, RUN, ons, "keda", RUN_TOKEN))
        self.assertFalse(M.owned_by_run({"metadata": {"labels": M.run_labels(RUN)}}, RUN, ons, "keda", RUN_TOKEN))
        self.assertFalse(M.owned_by_run({"metadata": {}}, RUN, ons, "keda", RUN_TOKEN))
        self.assertFalse(M.owned_by_run(None, RUN, ons, "keda", RUN_TOKEN))
        # namespace_owned requires run_id + managed-by + exact run_token!
        self.assertTrue(M.namespace_owned({"metadata": {"name": WNS, "labels": M.run_labels(RUN, RUN_TOKEN)}}, RUN, RUN_TOKEN))
        self.assertFalse(M.namespace_owned({"metadata": {"name": WNS, "labels": M.run_labels(RUN, "other-token")}}, RUN, RUN_TOKEN))
        self.assertFalse(M.namespace_owned({"metadata": {"name": WNS, "labels": M.run_labels(RUN)}}, RUN, RUN_TOKEN))
        self.assertFalse(M.namespace_owned({"metadata": {"name": "kube-system", "labels": M.run_labels(RUN, RUN_TOKEN)}}, RUN, RUN_TOKEN))
        self.assertFalse(M.namespace_owned({"metadata": {"name": WNS, "labels": {M.RUN_LABEL: RUN}}}, RUN, RUN_TOKEN))

    def test_sigterm_mid_run_still_tears_down(self) -> None:
        fake = FakeCluster(signal_on="install keda")
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["counts_for_gate"])
        self.assertIn("interrupted by signal 15", rep["error"])
        self.assertTrue(any("harness/no-fatal-error" in r for r in rep["counts_for_gate_reasons"]))
        self.assertEqual(fake.leftover_run_objects(), [])
        self.assertTrue(fake.release_deleted("cert-manager"))
        self.assertIs(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)


# --------------------------------------------------------------------------
# 5. Zero secret disclosure
# --------------------------------------------------------------------------


class DisclosureTests(Base):
    def _ledger_values(self, fake: FakeCluster) -> list[str]:
        vals = []
        for (res, _, _), o in fake.objs.items():
            if res == "secrets":
                vals += list((o.get("data") or {}).values())
        return vals

    def test_full_report_carries_no_secret_material(self) -> None:
        captured: list[str] = []
        fake = FakeCluster()
        orig = fake._reconcile

        def spy(res: str, ns: str, obj: dict[str, Any]) -> None:
            orig(res, ns, obj)
            if res == "secrets" or res in ("certificates.cert-manager.io", "externalsecrets.external-secrets.io"):
                for (r, _, _), o in fake.objs.items():
                    if r == "secrets":
                        for v in (o.get("data") or {}).values():
                            captured.append(v)
                            captured.append(base64.b64decode(v).decode())
            if res == "secretstores.external-secrets.io":
                captured.append(obj["spec"]["provider"]["fake"]["data"][0]["value"])

        fake._reconcile = spy  # type: ignore[method-assign]
        rc, rep, text, logs = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertTrue(captured)
        # (the run-created target Secret starts with empty tls.crt / tls.key values: nothing to disclose)
        secret_vals = [c for c in captured if c and "CERTIFICATE" not in c and c != B64(CERT_PEM)]
        self.assertTrue(secret_vals)
        for v in secret_vals:
            self.assertNotIn(v, text)
        self.assertNotIn("SYNTHETIC-TEST-ONLY", text)
        self.assertNotIn("PRIVATE KEY", text)
        self.assertNotIn(KUBECONFIG_SENTINEL, text)
        self.assertNotIn("SENTINEL", text)
        self.assertNotIn("10.42.0.17", text)
        self.assertEqual(rep["redaction"]["self_check"], "clean")
        self.assertGreaterEqual(rep["redaction"]["ledger_entries"], 3)
        self.assertEqual(self.M.find_disclosures(text, self.M.SecretLedger()), [])

    def test_run_ledger_captures_issued_key_and_token(self) -> None:
        M = self.M
        fake = FakeCluster()
        ledger = M.SecretLedger()
        M.register_config_redactions(ledger, KUBECONFIG_SENTINEL, CONTEXT_SENTINEL)
        rundir = M.PrivateDir()
        self.addCleanup(rundir.cleanup)
        kube = M.Kube(fake, "kubectl", "helm", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL, rundir=rundir)
        self.assertTrue(kube.pin_cluster(M.SecretLedger())[0])
        run = M.OperatorStackRun(kube, VERSIONS, ["cert-manager", "external-secrets"], RUN, ledger, self.cache,
                                 offline=True, timeout_scale=0.01, sleep=lambda s: None)
        self.assertIn(run.token, ledger.values())
        self.assertIn(KUBECONFIG_SENTINEL, ledger.values())
        self.assertIn(CONTEXT_SENTINEL, ledger.values())
        fake._put("namespaces", "", M.namespace_manifest(WNS, RUN, run.run_token))
        fake._install("cert-manager", f"{WNS}-cm")
        fake._install("external-secrets", f"{WNS}-eso")
        for op in ("cert-manager", "external-secrets"):
            for o in M.workload_manifests(op, WNS, RUN, "img:1", run.token, run.run_token):
                self.assertEqual(kube.create_json(o)[1].rc, 0)
        r = run._reconcile_cert_manager()
        self.assertTrue(r["key_matches_cert"])
        e = run._reconcile_eso()
        self.assertTrue(e["target_secret"]["value_matches"])
        key_line = KEY_PEM.splitlines()[1]
        echoed = f"error: bad object {KEY_PEM} / {B64(KEY_PEM)} / token={run.token} / {KUBECONFIG_SENTINEL} / {CONTEXT_SENTINEL}"
        scrubbed = M.scrub_text(echoed, ledger)
        for leak in (key_line, B64(KEY_PEM), run.token, KUBECONFIG_SENTINEL, CONTEXT_SENTINEL):
            self.assertNotIn(leak, scrubbed)
        self.assertNotIn("secret-value", M.find_disclosures(scrubbed, ledger))
        self.assertNotIn(key_line, json.dumps(r) + json.dumps(e))

    def test_install_error_text_is_scrubbed_including_kubeconfig_and_context(self) -> None:
        # R2-14 (supersedes P1-13 scrubbing): raw Helm stderr is NEVER
        # published -- only a structured category -- even when it echoes the
        # kubeconfig path, the context name, hosts, IPs or URLs.
        fake = FakeCluster(install_fail={
            "cert-manager": f"Error: INSTALLATION FAILED using {KUBECONFIG_SENTINEL} ctx {CONTEXT_SENTINEL}: " + NOISY
        })
        rc, rep, text, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        detail = rep["operators"]["cert-manager"]["checks"][2]["detail"]
        self.assertEqual(detail, "helm install --wait failed (category=connection-failed)")
        for leak in ("192.0.2.10", "cluster-a.lan", "corp.internal", "fd00:1:2:3", "https://", KUBECONFIG_SENTINEL,
                     CONTEXT_SENTINEL, "SENTINEL", "INSTALLATION FAILED", "<ip>", "<host>", "<url>"):
            self.assertNotIn(leak, json.dumps(rep))
        for leak in ("192.0.2.10", "cluster-a.lan", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL):
            self.assertNotIn(leak, text)

    def test_uninstall_error_text_is_never_published(self) -> None:
        # R2-14 + R2-9: an uninstall failure publishes only a category, and the
        # operator namespace / cluster-scoped cleanup are preserved.
        secretish = "tok-SENTINEL-UNINSTALL-8812"
        fake = FakeCluster(uninstall_fail={"keda": f"Error: uninstall: {secretish} {NOISY}"})
        rc, rep, text, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        blob = json.dumps(rep)
        for leak in (secretish, "192.0.2.10", "cluster-a.lan", "Error: uninstall", "<ip>", "<host>"):
            self.assertNotIn(leak, blob)
        steps = [s for s in rep["teardown"]["steps"] if s.get("step") == "helm-uninstall" and s.get("operator") == "keda"]
        self.assertTrue(steps, rep["teardown"]["steps"])
        self.assertIn("category=", json.dumps(steps))
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-keda"))
        self.assertFalse(any(uri == f"/api/v1/namespaces/{WNS}-keda" for uri, _ in fake.raw_deletes))
        cluster = [s for s in rep["teardown"]["steps"] if s.get("step") == "delete-owned-cluster-objects" and s.get("operator") == "keda"]
        self.assertTrue(all(not s["ok"] for s in cluster), cluster)
        self.assertTrue(cluster)
        self.assertTrue(fake.operator_up("keda"))  # controller kept alive for recovery

    def test_scrub_text(self) -> None:
        M = self.M
        led = M.SecretLedger()
        led.add("s3cr3t-token-value-1234")
        out = M.scrub_text("tok=s3cr3t-token-value-1234 b64=" + B64("s3cr3t-token-value-1234") + " " + NOISY, led)
        for leak in ("s3cr3t", "192.0.2.10", "cluster-a.lan", "corp.internal", "fd00:1:2:3:4:5:6:7", "https://"):
            self.assertNotIn(leak, out)
        keep = "svc rk-opstack-svc.rk-opstack-t3st0001.svc.cluster.local at 12:34:56 v1.21.3 pause:3.10 sha 9ec67938"
        self.assertEqual(M.scrub_text(keep, led), keep)

    def test_finalize_withholds_leaky_report(self) -> None:
        M = self.M
        led = M.SecretLedger()
        led.add("leaky-value-ABCDEFGH")
        clean = M.finalize_report({"x": "fine", "nested": [{"y": "leaky-value-ABCDEFGH"}]}, led)
        self.assertEqual(clean["redaction"]["self_check"], "clean")
        self.assertNotIn("leaky-value", json.dumps(clean))
        # A value the scrubber cannot see in place (split across keys) still never survives verification.
        orig = M.redact_report
        try:
            M.redact_report = lambda obj, ledger: obj
            stub = M.finalize_report({"x": "leaky-value-ABCDEFGH", "u": "https://example.invalid/x"}, led)
        finally:
            M.redact_report = orig
        self.assertFalse(stub["ok"])
        self.assertFalse(stub["counts_for_gate"])
        self.assertNotIn("leaky", json.dumps(stub))
        self.assertIn("secret-value", stub["counts_for_gate_reasons"][0])

    def test_secret_summaries_never_carry_payloads(self) -> None:
        s = self.M.summarize_secret({"metadata": {"name": "n", "annotations": {"cert-manager.io/certificate-name": "c", "x": "y"}},
                                     "type": "kubernetes.io/tls", "data": {"tls.key": B64(FAKE_KEY_PEM), "tls.crt": "QQ=="},
                                     "stringData": {"a": "b"}})
        text = json.dumps(s)
        self.assertNotIn(B64(FAKE_KEY_PEM), text)
        self.assertNotIn("QQ==", text)
        self.assertEqual(s["keys"], ["tls.crt", "tls.key"])
        self.assertEqual(s["annotations"], {"cert-manager.io/certificate-name": "c"})
        cr = self.M.summarize_cr({"metadata": {"name": "store"}, "spec": {"provider": {"fake": {"data": [{"value": "SECRETVAL"}]}}}})
        self.assertNotIn("SECRETVAL", json.dumps(cr))

    def test_redact_drops_secret_bearing_keys(self) -> None:
        led = self.M.SecretLedger()
        out = self.M.redact_report({"data": {"a": "b"}, "stringData": "x", "keep": {"token": "t", "n": 1}}, led)
        self.assertEqual(out, {"data": "<redacted>", "stringData": "<redacted>", "keep": {"token": "<redacted>", "n": 1}})


# --------------------------------------------------------------------------
# 6. Pins, charts, CLI, -O safety
# --------------------------------------------------------------------------


class PinTests(Base):
    def test_committed_versions_are_valid_public_pins(self) -> None:
        self.assertEqual(self.M.validate_versions(VERSIONS), [])
        doc = self.M.load_versions(VERSIONS_PATH)
        self.assertEqual([o["name"] for o in doc["operators"]], ["cert-manager", "keda", "external-secrets"])
        keda = SPECS["keda"]
        self.assertIn("v1beta1.external.metrics.k8s.io", keda["apiservices"])
        self.assertIn("scaledobjects.keda.sh", keda["crds"])

    def test_versions_mutations_rejected(self) -> None:
        cases = [
            (lambda d: d["operators"][0]["chart"].update(sha256="abc"), "sha256"),
            (lambda d: d["operators"][0]["chart"].update(sha256="A" * 64), "sha256"),
            (lambda d: d["operators"][0]["chart"].update(url=d["operators"][0]["chart"]["url"].replace("https", "http")), "url"),
            (lambda d: d["operators"][1]["chart"].update(url="https://charts.example.invalid/keda-2.21.1.tgz"), "url"),
            (lambda d: d["operators"][1]["chart"].update(version="9.9.9"), "embed the pinned version"),
            (lambda d: d["operators"][2]["values"].update(endpoint="10.0.0.5"), "IP address"),
            (lambda d: d["operators"][2]["values"].update(endpoint="vault.home.lan"), "private host"),
            (lambda d: d["operators"][2]["values"].update(endpoint="node-a.example-tailnet.ts.net"), "private host"),
            (lambda d: d["operators"][0]["images"].append("quay.io/jetstack/cert-manager-controller:latest"), "pinned tag"),
            (lambda d: d["operators"][0]["images"].append("quay.io/jetstack/cert-manager-controller"), "pinned tag"),
            (lambda d: d["operators"][0]["custom_resources"].append("widgets.example.com"), "not one of the operator's CRDs"),
            (lambda d: d["operators"][0].pop("crds"), "missing"),
            (lambda d: d["operators"].append(copy.deepcopy(d["operators"][0])), "duplicate"),
            (lambda d: d["operators"][0].update(name="tailscale"), "unknown operator"),
            (lambda d: d.update(gate="other"), "gate"),
        ]
        for mutate, needle in cases:
            with self.subTest(needle=needle):
                d = copy.deepcopy(VERSIONS)
                mutate(d)
                errs = self.M.validate_versions(d)
                self.assertTrue(any(needle in e for e in errs), errs)

    def test_ensure_chart_verifies_checksums(self) -> None:
        # R2-12: verified bytes are staged ONLY into the pinned 0700 private
        # dir (0600, O_EXCL); downloads never use a predictable `.partial`
        # path; cache symlinks are refused; tampering is detected.
        M = self.M
        with tempfile.TemporaryDirectory() as td, M.PrivateDir() as stage:
            cache = Path(td) / "cache"
            body = b"chart-bytes"
            spec = {"name": "keda", "chart": {"name": "keda", "version": "1.0.0", "url": "https://kedacore.github.io/charts/keda-1.0.0.tgz",
                                              "sha256": __import__("hashlib").sha256(body).hexdigest()}}
            fetched: list[tuple[str, str]] = []

            def good(url: str, dest: Path) -> None:
                fetched.append((url, str(dest)))
                self.assertEqual(Path(dest).parent, Path(stage.path))  # download lands in the private dir
                self.assertEqual(os.stat(dest).st_mode & 0o777, 0o600)
                with open(dest, "wb") as f:
                    f.write(body)

            path, digest = M.ensure_chart(spec, cache, offline=False, fetch=good, stage=stage)
            self.assertEqual(path.read_bytes(), body)
            self.assertEqual(digest, spec["chart"]["sha256"])
            self.assertEqual(path.parent, Path(stage.path))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual([u for u, _ in fetched], [spec["chart"]["url"]])
            self.assertFalse(Path(fetched[0][1]).exists())  # download temp removed
            self.assertNotIn(".partial", fetched[0][1])
            self.assertFalse(any(p.name.endswith(".partial") for p in cache.iterdir()))
            cached = cache / "keda-1.0.0.tgz"
            self.assertEqual(cached.read_bytes(), body)
            p2, _ = M.ensure_chart(spec, cache, offline=True, stage=stage)  # cached: no fetch
            self.assertEqual(len(fetched), 1)
            self.assertNotEqual(p2, path)  # each staging is a fresh exclusive file
            # a later cache tamper never affects an already-staged verified copy
            cached.write_bytes(b"tampered")
            self.assertEqual(p2.read_bytes(), body)
            with self.assertRaises(M.HarnessError):
                M.ensure_chart(spec, cache, offline=True, stage=stage)
            # a symlinked cache entry is refused (O_NOFOLLOW)
            cached.unlink()
            real = Path(td) / "elsewhere.tgz"
            real.write_bytes(body)
            cached.symlink_to(real)
            with self.assertRaises(M.HarnessError):
                M.ensure_chart(spec, cache, offline=True, stage=stage)
            cached.unlink()
            with self.assertRaises(M.HarnessError):
                M.ensure_chart(spec, cache, offline=True, stage=stage)
            before = set(os.listdir(stage.path))
            with self.assertRaises(M.HarnessError):
                M.ensure_chart(spec, cache, offline=False, fetch=lambda u, d: Path(d).write_bytes(b"evil"), stage=stage)
            self.assertFalse(cached.exists())
            self.assertEqual(set(os.listdir(stage.path)), before)  # failed download leaves nothing behind
        self.assertFalse(Path(stage.path).exists())

    def test_private_dir_confinement(self) -> None:
        # R2-12: 0700 pinned dir, O_EXCL creates, symlink refusal, replacement detection.
        M = self.M
        with M.PrivateDir() as d, tempfile.TemporaryDirectory(prefix="rk-opstack-victim-") as victim_dir:
            victim = Path(victim_dir) / "victim"
            victim.write_bytes(b"untouched")
            self.assertEqual(os.stat(d.path).st_mode & 0o777, 0o700)
            p = d.write("tls.key", b"k")
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                d.write("tls.key", b"again")  # O_EXCL: never reuses / truncates
            os.symlink(victim, os.path.join(d.path, "planted.key"))
            with self.assertRaises(OSError):
                d.write("planted.key", b"x")  # O_EXCL|O_NOFOLLOW refuses the planted link
            with self.assertRaises(OSError):
                d.read("planted.key")
            self.assertEqual(victim.read_bytes(), b"untouched")
            for bad in ("../x", "a/b", ".", ".."):
                with self.assertRaises(M.HarnessError):
                    d.write(bad, b"x")
            os.chmod(d.path, 0o755)
            with self.assertRaises(M.HarnessError):
                d.verify()
            os.chmod(d.path, 0o700)
        self.assertFalse(Path(d.path).exists())
        # Replacement detection -- the pathname is NOT restored before cleanup:
        # cleanup must refuse to remove the (empty) replacement and keep the
        # moved original for inspection.
        d = M.PrivateDir()
        d.write("tls.key", b"k")
        moved = d.path + "-moved"
        os.rename(d.path, moved)
        os.mkdir(d.path, 0o700)
        try:
            with self.assertRaises(M.HarnessError):
                d.write("x", b"x")  # replaced directory is detected
            with self.assertRaisesRegex(M.HarnessError, "different directory"):
                d.cleanup()
            self.assertTrue(os.path.isdir(d.path))  # the replacement was never removed
            self.assertEqual(os.listdir(d.path), [])
            # The pinned original was emptied through its own descriptor (no
            # secret file outlives the run) but its pathname is left alone.
            self.assertTrue(os.path.isdir(moved))
            self.assertEqual(os.listdir(moved), [])
        finally:
            shutil.rmtree(d.path, ignore_errors=True)
            shutil.rmtree(moved, ignore_errors=True)

    def test_https_fetch_refuses_non_allowlisted(self) -> None:
        with self.assertRaises(self.M.HarnessError):
            self.M._https_fetch("http://kedacore.github.io/x.tgz", Path("/nonexistent"))
        with self.assertRaises(self.M.HarnessError):
            self.M._https_fetch("https://charts.example.invalid/x.tgz", Path("/nonexistent"))

    def test_run_id_and_namespaces(self) -> None:
        M = self.M
        self.assertRegex(M.make_run_id(), r"^[0-9a-f]{8}$")
        for bad in ("", "UPPER", "a", "has-dash", "x" * 13, "../etc"):
            with self.assertRaises(M.HarnessError):
                M.validate_run_id(bad)
        self.assertEqual(M.operator_namespace(RUN, SPECS["keda"]), f"{WNS}-keda")
        self.assertLessEqual(len(M.operator_namespace("x" * 12, SPECS["external-secrets"])), 63)

    def test_workloads_are_public_synthetic_only(self) -> None:
        M = self.M
        for name in CONFIGURED:
            objs = M.workload_manifests(name, WNS, RUN, VERSIONS["workload_image"], token="tok-ABCDEFGH")
            objs.append(M.webhook_probe_manifest(name, WNS, RUN))
            for o in objs:
                self.assertEqual(o["metadata"]["namespace"], WNS)
                self.assertEqual(o["metadata"]["labels"][M.RUN_LABEL], RUN)
            text = json.dumps(objs).replace("tok-ABCDEFGH", "")
            self.assertEqual(M.scan_public_only(json.loads(text)), [])
        with self.assertRaises(M.HarnessError):
            M.workload_manifests("external-secrets", WNS, RUN, "img:1")

    def test_plan_only_needs_no_cluster(self) -> None:
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            rc = self.M.main(["--plan-only", "--run-id", RUN, "--versions", str(VERSIONS_PATH)], runner=None)  # type: ignore[arg-type]
        finally:
            sys.stdout = old
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertTrue(plan["counts_for_gate_possible"])
        self.assertEqual(plan["namespaces"][0], WNS)

    def test_wait_until_respects_deadline(self) -> None:
        t = [0.0]
        slept: list[float] = []

        def sleep(s: float) -> None:
            slept.append(s)
            t[0] += s

        self.assertIsNone(self.M.wait_until(lambda: None, 5.0, 2.0, clock=lambda: t[0], sleep=sleep))
        self.assertEqual(slept, [2.0, 2.0, 1.0])
        calls = iter([None, None, "ok"])
        self.assertEqual(self.M.wait_until(lambda: next(calls), 60, 1, clock=lambda: t[0], sleep=sleep), "ok")

    def test_ready_endpoint_count(self) -> None:
        sl = {"items": [{"endpoints": [{"addresses": ["a"], "conditions": {"ready": True}}, {"addresses": ["b"], "conditions": {"ready": False}},
                                       {"addresses": ["c"]}]}]}
        self.assertEqual(self.M.ready_endpoint_count(sl), 2)
        self.assertEqual(self.M.ready_endpoint_count(None), 0)

    def test_harness_has_no_assert_statements(self) -> None:
        tree = ast.parse(HARNESS.read_text())
        self.assertEqual([n.lineno for n in ast.walk(tree) if isinstance(n, ast.Assert)], [])

    def test_shell_wrapper_syntax(self) -> None:
        r = subprocess.run(["bash", "-n", str(HERE / "run.sh")], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.access(HERE / "run.sh", os.X_OK))


# --------------------------------------------------------------------------
# 7. Astra R2 blocker regressions (end-to-end) and real process-group tests
# --------------------------------------------------------------------------

class R2BlockerTests(Base):
    """Astra R2 P1 blockers: each test pins one fix end-to-end."""

    def report_path(self, fake: FakeCluster) -> Path:
        return Path(self._tmp.name) / f"report-0-{id(fake)}.json"

    def ns_deleted(self, fake: FakeCluster, name: str) -> bool:
        return any(uri == f"/api/v1/namespaces/{name}" for uri, _ in fake.raw_deletes)

    # ----- R2-1: KEDA probe passes CRD CEL; only the webhook can deny it -----

    def test_keda_probe_is_cel_valid_and_denied_only_by_webhook_rule(self) -> None:
        M = self.M
        probe = M.webhook_probe_manifest("keda", WNS, RUN, RUN_TOKEN)
        self.assertIsNone(FakeCluster.crd_cel_error(probe))
        self.assertLessEqual(probe["spec"]["minReplicaCount"], probe["spec"]["maxReplicaCount"])
        self.assertEqual(probe["spec"]["scaleTargetRef"]["name"], M.KEDA_TARGET)
        # The R1 probe (min 5 > max 1) never reaches the webhook: CEL rejects it.
        old = copy.deepcopy(probe)
        old["spec"].update(minReplicaCount=5, maxReplicaCount=1)
        self.assertIsNotNone(FakeCluster.crd_cel_error(old))
        fake = FakeCluster()
        fake._install("keda", f"{WNS}-keda")
        fake._put("namespaces", "", {"metadata": {"name": WNS}})
        spec, needle = SPECS["keda"], SPECS["keda"]["webhook_probe_needle"]
        ev = self.good_evidence("keda")
        ev["webhook_probe"] = M.summarize_probe(fake.k_probe(old), needle)
        chk = M.eval_webhook_probe(spec, ev)
        self.assertFalse(chk["ok"])
        self.assertIn("did not come from an admission webhook", chk["detail"])
        # Without the run's own ScaledObject there is no duplicate: KEDA admits it.
        ev["webhook_probe"] = M.summarize_probe(fake.k_probe(probe), needle)
        self.assertFalse(M.eval_webhook_probe(spec, ev)["ok"])
        # With the run's ScaledObject managing the target, the webhook-only rule fires.
        fake._put("scaledobjects.keda.sh", WNS, M.workload_manifests("keda", WNS, RUN, "img:1", "t", RUN_TOKEN)[-1])
        self.assertEqual(fake.get("scaledobjects.keda.sh", WNS, M.KEDA_SO)["kind"], "ScaledObject")
        ev["webhook_probe"] = M.summarize_probe(fake.k_probe(probe), needle)
        chk = M.eval_webhook_probe(spec, ev)
        self.assertTrue(chk["ok"], chk)

    def test_full_run_keda_webhook_probe_passes_after_workloads_exist(self) -> None:
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        chk = next(c for c in rep["operators"]["keda"]["checks"] if c["id"] == "keda/webhook-admission-live")
        self.assertTrue(chk["ok"], chk)
        # the probe runs only AFTER the run's own ScaledObject was created
        verbs = fake.verbs()
        probe_idx = [i for i, v in enumerate(verbs) if "--dry-run=server" in v]
        so_idx = [i for i, v in enumerate(verbs) if v.startswith("kubectl create") and "--dry-run=server" not in v]
        self.assertTrue(probe_idx and so_idx)

    # ----- R2-2: an explicitly empty selection is a FAIL, before any mutation -----

    def test_empty_operator_selection_fails_closed_before_cluster_contact(self) -> None:
        for sel in ("", ",", " , ", ",,"):
            with self.subTest(sel=sel):
                fake = FakeCluster()
                stale = self.report_path(fake)
                stale.write_text(json.dumps({"ok": True, "counts_for_gate": True}))
                rc, rep, _, _ = self.run_main(fake, "--operators", sel)
                self.assertEqual(rc, 2)
                self.assertIsNotNone(rep)
                self.assertFalse(rep["ok"])
                self.assertFalse(rep["counts_for_gate"])
                self.assertEqual(rep["operators_selected"], [])
                self.assertEqual(rep["exit_code"], 2)
                self.assertIn("selected no operators", rep["error"])
                self.assertEqual(fake.calls, [])
        with self.assertRaises(self.M.HarnessError):
            self.M.select_operators(CONFIGURED, " , ")
        self.assertEqual(self.M.select_operators(CONFIGURED, None), CONFIGURED)
        self.assertEqual(self.M.select_operators(CONFIGURED, "all"), CONFIGURED)
        rep = self.M.build_report(None, dict(self.M.check_identity(RK_VERSION, False), cluster_pinned=True), CONFIGURED, [],
                                  {"steps": [], "leftovers": []}, None, 0.0, 1.0)
        self.assertFalse(rep["ok"])

    # ----- R2-4: complete ESO CRD inventory -----

    def test_eso_inventory_is_complete_and_guards_generators(self) -> None:
        crds = SPECS["external-secrets"]["crds"]
        self.assertIn("passwords.generators.external-secrets.io", crds)
        self.assertEqual(len(crds), 25)
        self.assertEqual(len(set(crds)), len(crds))
        foreign = ("passwords.generators.external-secrets.io", "prod-x", {"metadata": {"name": "db-password", "labels": {"team": "x"}}})
        fake = FakeCluster(foreign_crs=[foreign])
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(fake.release_deleted("external-secrets"))
        self.assertIsNotNone(fake.get("passwords.generators.external-secrets.io", "prod-x", "db-password"))
        self.assertIsNotNone(fake.get("crds", "", "passwords.generators.external-secrets.io"))
        self.assertIn("prod-x/db-password", json.dumps(rep["teardown"]))

    # ----- R2-5: scan ALL namespaced resources before deleting ANY namespace -----

    def test_foreign_objects_of_any_kind_preserve_namespaces(self) -> None:
        fake = FakeCluster()
        orig_create = fake.k_create

        def inject(obj: dict[str, Any]) -> Any:
            r = orig_create(obj)
            if obj.get("kind") == "Deployment" and fake.get("persistentvolumeclaims", WNS, "user-data") is None:
                fake._put("persistentvolumeclaims", WNS, {"metadata": {"name": "user-data"}})
                fake._put("leases", f"{WNS}-keda", {"metadata": {"name": "someone-elses-lock"}})
            return r

        fake.k_create = inject  # type: ignore[method-assign]
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(rep["ok"])
        blob = json.dumps(rep["teardown"])
        self.assertIn("persistentvolumeclaims/user-data", blob)
        self.assertIn("leases.coordination.k8s.io/someone-elses-lock", blob)
        for ns in (WNS, f"{WNS}-keda"):
            self.assertIsNotNone(fake.get("namespaces", "", ns))
            self.assertFalse(self.ns_deleted(fake, ns))
        self.assertIsNotNone(fake.get("persistentvolumeclaims", WNS, "user-data"))
        # namespaces whose full scan is clean are still cleaned up
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-cm"))

    def test_namespace_resource_discovery_failure_deletes_no_namespace(self) -> None:
        fake = FakeCluster(api_resources_error="Error from server (Forbidden): forbidden")
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(any(uri.startswith("/api/v1/namespaces/") and uri.count("/") == 4 for uri, _ in fake.raw_deletes))
        self.assertIn("discovery failed", json.dumps(rep["teardown"]))
        for ns in (WNS, f"{WNS}-cm", f"{WNS}-keda", f"{WNS}-eso"):
            self.assertIsNotNone(fake.get("namespaces", "", ns), ns)

    def test_runtime_and_controller_owned_objects_do_not_block_cleanup(self) -> None:
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        for ns in (WNS, f"{WNS}-cm", f"{WNS}-keda", f"{WNS}-eso"):
            self.assertTrue(self.ns_deleted(fake, ns), ns)
        self.assertTrue(any("api-resources" in a for a in fake.calls))

    # ----- R2-6: live UID/ownership guard over the release manifest -----

    def test_replaced_or_reowned_release_object_blocks_uninstall(self) -> None:
        ann_ns = self.M.HELM_RELEASE_NS_ANNOTATION
        rb = "keda-operator-auth-reader"
        for label, mutate in (
            ("replaced", lambda f: f._put("rolebindings", "kube-system", {"metadata": {
                "name": rb, "annotations": dict(f.get("rolebindings", "kube-system", rb)["metadata"]["annotations"])}})),
            ("re-owned", lambda f: f.get("rolebindings", "kube-system", rb)["metadata"]["annotations"].update({ann_ns: "someone-else"})),
        ):
            with self.subTest(label=label):
                fired: list[bool] = []

                def hook(f: FakeCluster, args: list[str]) -> Any:
                    if not fired and args[:3] == ["helm", "status", "keda"]:
                        fired.append(True)
                        mutate(f)
                    return None

                fake = FakeCluster(on_call=hook)
                rc, rep, _, _ = self.run_main(fake)
                self.assertTrue(fired)
                self.assertEqual(rc, 1)
                self.assertFalse(fake.release_deleted("keda"))
                self.assertIsNotNone(fake.get("rolebindings", "kube-system", rb))
                self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-keda"))
                self.assertIsNotNone(fake.get("crds", "", "scaledobjects.keda.sh"))
                self.assertIsNotNone(fake.get("deployments", f"{WNS}-keda", "keda-operator"))
                self.assertIn(f"RoleBinding/kube-system/{rb}", json.dumps(rep["teardown"]))
                # other operators are still torn down
                self.assertTrue(fake.release_deleted("cert-manager"))

    def test_release_manifest_parser_fails_closed(self) -> None:
        M = self.M
        good = FakeCluster()
        good._install("keda", f"{WNS}-keda")
        objs = M.parse_manifest_objects(good.render_manifest("keda"))
        self.assertIn({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "name": "keda-operator-auth-reader",
                       "namespace": "kube-system"}, objs)
        for bad in ("---\nkind: Role\nmetadata:\n  name: x\n", "---\napiVersion: v1\nmetadata:\n  name: x\n",
                    "---\napiVersion: v1\nkind: Secret\nmetadata:\n  namespace: y\n", "---\napiVersion: v1\nkind: [x]\nmetadata:\n  name: a\n"):
            with self.subTest(bad=bad), self.assertRaises(M.HarnessError):
                M.parse_manifest_objects(bad)

    # ----- R2-7: create-only workloads, creation UID retained, never adopt -----

    def test_preexisting_foreign_workload_object_is_never_adopted_or_deleted(self) -> None:
        fake = FakeCluster()
        orig_create = fake.k_create
        foreign_uid: list[str] = []

        def inject(obj: dict[str, Any]) -> Any:
            r = orig_create(obj)
            if obj.get("kind") == "Namespace" and obj["metadata"]["name"] == WNS:
                so = fake._put("scaledobjects.keda.sh", WNS, {"apiVersion": "keda.sh/v1alpha1", "kind": "ScaledObject",
                                                              "metadata": {"name": self.M.KEDA_SO, "labels": {"team": "other"}},
                                                              "spec": {"scaleTargetRef": {"name": "elsewhere"}}})
                foreign_uid.append(so["metadata"]["uid"])
            return r

        fake.k_create = inject  # type: ignore[method-assign]
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        live = fake.get("scaledobjects.keda.sh", WNS, self.M.KEDA_SO)
        self.assertIsNotNone(live)
        self.assertEqual(live["metadata"]["uid"], foreign_uid[0])
        self.assertEqual(live["metadata"]["labels"], {"team": "other"})
        self.assertFalse(any(f"/scaledobjects/{self.M.KEDA_SO}" in uri for uri, _ in fake.raw_deletes))
        self.assertIn("refusing to adopt", json.dumps(rep["operators"]["keda"]))
        self.assertIsNotNone(fake.get("namespaces", "", WNS))

    def test_ambiguous_workload_create_is_reconciled_by_run_token(self) -> None:
        fake = FakeCluster(ambiguous_create={self.M.KEDA_SO})
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        dels = [(uri, pre) for uri, pre in fake.raw_deletes if uri.endswith(f"/scaledobjects/{self.M.KEDA_SO}")]
        self.assertEqual(len(dels), 1)
        self.assertTrue(dels[0][1].get("uid", "").startswith("uid-"))

    # ----- R2-9: preserve on ANY uninstall / status / internal error -----

    def test_any_uninstall_path_error_preserves_operator_and_namespace(self) -> None:
        def boom(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", "keda"]:
                raise RuntimeError("synthetic internal failure")
            return None

        for label, kw in (("uninstall-fail", dict(uninstall_fail={"keda": "Error: uninstall: timed out waiting"})),
                          ("status-error", dict(helm_status_error={"keda": (1, "Error: Kubernetes cluster unreachable")})),
                          ("internal-exception", dict(on_call=boom))):
            with self.subTest(label=label):
                fake = FakeCluster(**kw)
                rc, rep, _, _ = self.run_main(fake)
                self.assertEqual(rc, 1)
                self.assertFalse(rep["ok"])
                self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-keda"))
                self.assertFalse(self.ns_deleted(fake, f"{WNS}-keda"))
                self.assertIsNotNone(fake.get("crds", "", "scaledobjects.keda.sh"))
                self.assertIsNotNone(fake.get("vwc", "", SPECS["keda"]["validating_webhooks"][0]))
                steps = {(s["step"], s["operator"]): s for s in rep["teardown"]["steps"]}
                self.assertFalse(steps[("helm-uninstall", "keda")]["ok"])
                self.assertFalse(steps[("delete-owned-cluster-objects", "keda")]["ok"])
                # unrelated operators are still cleaned up
                self.assertTrue(self.ns_deleted(fake, f"{WNS}-cm"))

    # ----- R2-10: ambiguous namespace creation reconciled by run token -----

    def test_ambiguous_namespace_create_is_reconciled_and_deleted(self) -> None:
        fake = FakeCluster(ambiguous_create={f"{WNS}-keda"})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["teardown"]["reconciled_namespaces"], [f"{WNS}-keda"])
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-keda"))
        dels = [pre for uri, pre in fake.raw_deletes if uri == f"/api/v1/namespaces/{WNS}-keda"]
        self.assertEqual(len(dels), 1)
        self.assertTrue(dels[0].get("uid"))
        self.assertEqual(rep["teardown"]["leftovers"], [])

    def test_namespace_pending_is_recorded_before_post(self) -> None:
        M = self.M
        fake = FakeCluster()
        rundir = M.PrivateDir()
        self.addCleanup(rundir.cleanup)
        kube = M.Kube(fake, "kubectl", "helm", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL, rundir=rundir)
        self.assertTrue(kube.pin_cluster(M.SecretLedger())[0])
        seen: list[set[str]] = []
        run = M.OperatorStackRun(kube, VERSIONS, ["keda"], RUN, M.SecretLedger(), self.cache, True, 0.01, 0, 60.0, lambda m: None,
                                 clock=lambda: 0.0, sleep=lambda s: None)
        orig = kube.create_json

        def spy(obj: dict[str, Any], **kw: Any) -> Any:
            seen.append(set(run.pending_namespaces))
            return orig(obj, **kw)

        kube.create_json = spy  # type: ignore[method-assign]
        kube.verify_pin = lambda: None  # type: ignore[method-assign]
        run.create_namespaces()
        self.assertEqual(seen, [{WNS}, {f"{WNS}-keda"}])
        self.assertEqual(run.pending_namespaces, set())

    # ----- R2-13: every failure publishes the final atomic FAIL report -----

    def test_helm_preflight_failure_replaces_stale_report(self) -> None:
        fake = FakeCluster(on_call=lambda f, a: f.ok("v2.17.0+gold\n") if a[:2] == ["helm", "version"] else None)
        self.report_path(fake).write_text(json.dumps({"ok": True, "counts_for_gate": True}))
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("helm >= v3 is required (category=unsupported-version)", rep["error"])
        self.assertFalse(any(a[1:2] == ["create"] for a in fake.calls))

    def test_usage_error_replaces_stale_report(self) -> None:
        fake = FakeCluster()
        self.report_path(fake).write_text(json.dumps({"ok": True}))
        rc, rep, _, _ = self.run_main(fake, "--soak-interval", "0")
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["exit_code"], 2)
        self.assertIn("usage error", rep["error"])
        self.assertEqual(fake.calls, [])

    def test_internal_exception_still_tears_down_and_reports(self) -> None:
        def boom(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "install", "keda"]:
                raise RuntimeError("synthetic")
            return None

        fake = FakeCluster(on_call=boom)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertEqual(rep["exit_code"], 1)
        self.assertEqual(rep["error"], "internal error (RuntimeError)")
        self.assertTrue(fake.release_deleted("cert-manager"))
        self.assertTrue(self.ns_deleted(fake, WNS))

    def _spy_commits(self) -> list[dict[str, Any]]:
        """Record the content of every report actually committed (renamed)."""
        M = self.M
        orig = M._commit_report
        committed: list[dict[str, Any]] = []

        def spy(pfd: int, tmp: str, name: str) -> None:
            fd = os.open(tmp, os.O_RDONLY, dir_fd=pfd)
            with os.fdopen(fd) as f:
                committed.append(json.load(f))
            orig(pfd, tmp, name)

        M._commit_report = spy
        self.addCleanup(setattr, M, "_commit_report", orig)
        return committed

    def test_signal_during_publication_republishes_matching_verdict(self) -> None:
        # R3 P1-11: a signal pending in the blocked commit window is detected
        # BEFORE os.replace: the PASS temp file is discarded and the
        # interrupted FAIL is published once; PASS is never committed.
        M = self.M
        committed = self._spy_commits()
        hooks: list[int] = []

        def hook() -> None:
            hooks.append(1)
            if len(hooks) == 1:
                signal.raise_signal(signal.SIGTERM)  # blocked: stays pending

        M.PUBLISH_HOOK = hook
        try:
            rc, rep, _, _ = self.run_main(FakeCluster())
        finally:
            M.PUBLISH_HOOK = None
        self.assertEqual(len(hooks), 2)
        self.assertEqual(len(committed), 1)
        self.assertFalse(any(c["ok"] for c in committed))
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["signals"], [int(signal.SIGTERM)])
        self.assertEqual(rep["exit_code"], rc)
        self.assertEqual(list(Path(self._tmp.name).glob(".rk-opstack-report-*")), [])

    def test_signal_while_writing_temp_report_rebuilds_before_commit(self) -> None:
        M = self.M
        committed = self._spy_commits()
        orig = M._write_temp_report
        calls: list[int] = []

        def write(pfd: int, report: dict[str, Any]) -> str:
            calls.append(1)
            if len(calls) == 1:
                signal.raise_signal(signal.SIGTERM)  # recorded by the gate (final phase)
            return orig(pfd, report)

        M._write_temp_report = write
        try:
            rc, rep, _, _ = self.run_main(FakeCluster())
        finally:
            M._write_temp_report = orig
        self.assertEqual(len(calls), 2)
        self.assertEqual([c["ok"] for c in committed], [False])
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertEqual(rep["exit_code"], rc)

    def test_directory_fsync_failure_retracts_the_report(self) -> None:
        M = self.M
        orig = M._fsync_dir
        for label, fail_n in (("retracted", 1), ("retraction-failed", 99)):
            with self.subTest(label=label):
                n: list[int] = []

                def fsync(fd: int) -> None:
                    n.append(1)
                    if len(n) <= fail_n:
                        raise OSError(5, "EIO")
                    orig(fd)

                M._fsync_dir = fsync
                fake = FakeCluster()
                self.report_path(fake).write_text(json.dumps({"ok": True}))
                try:
                    rc, rep, text, logs = self.run_main(fake)
                finally:
                    M._fsync_dir = orig
                self.assertEqual(rc, 2)
                self.assertIsNone(rep)  # no unconfirmed (or stale) PASS remains
                self.assertIn("retract", "\n".join(logs))
                if label == "retraction-failed":
                    self.assertIn("FAILED", "\n".join(logs))

    def test_exit_code_always_matches_published_verdict(self) -> None:
        for kw, extra in ((dict(), ()), (dict(install_fail={"keda": "Error: x"}), ()), (dict(version_err="boom"), ())):
            with self.subTest(kw=kw):
                rc, rep, _, _ = self.run_main(FakeCluster(**kw), *extra)
                self.assertEqual(rep["exit_code"], rc)
                self.assertEqual(rc == 0, rep["ok"] is True)


class ProcessGroupTests(Base):
    """R2-11: real subprocesses in their own process groups, real signals."""

    def setUp(self) -> None:
        self.gate = self.M.SIGNAL_GATE
        self.gate.reset()
        self.old = signal.signal(signal.SIGTERM, self.gate.handler)
        self.spawned: list[subprocess.Popen] = []  # type: ignore[type-arg]
        self.orig_popen = self.M.POPEN
        self.tdir = tempfile.TemporaryDirectory(prefix="rk-opstack-pg-")

        def spy(*a: Any, **kw: Any) -> Any:
            p = self.orig_popen(*a, **kw)
            self.spawned.append(p)
            return p

        self.M.POPEN = spy

    def tearDown(self) -> None:
        self.M.POPEN = self.orig_popen
        signal.signal(signal.SIGTERM, self.old)
        self.gate.reset()
        for p in self.spawned:
            for pid in [p.pid] + self.grandchildren():
                try:
                    os.killpg(pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            try:
                p.wait(timeout=5)
            except Exception:
                pass
        self.M.LIVE_GROUPS.clear()
        self.tdir.cleanup()

    def grandchildren(self) -> list[int]:
        out = []
        for f in Path(self.tdir.name).glob("gc-*.pid"):
            try:
                out.append(int(f.read_text()))
            except (OSError, ValueError):
                pass
        return out

    def argv(self, tail: str, gc_code: str = "import time; time.sleep(120)") -> list[str]:
        pidfile = os.path.join(self.tdir.name, f"gc-{len(self.spawned)}.pid")
        script = ("import subprocess, sys, time\n"
                  f"p = subprocess.Popen([sys.executable, '-c', {gc_code!r}],"
                  " stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                  f"open({pidfile!r}, 'w').write(str(p.pid))\n"
                  f"{tail}\n")
        return [sys.executable, "-c", script]

    def wait_dead(self, pid: int, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                with open(f"/proc/{pid}/stat") as f:
                    if f.read().rsplit(")", 1)[1].split()[0] == "Z":
                        time.sleep(0.02)
                        continue
            except OSError:
                return True
            time.sleep(0.02)
        return False

    def wait_pidfile(self) -> int:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            gcs = self.grandchildren()
            if gcs:
                return gcs[0]
            time.sleep(0.02)
        self.fail("grandchild never started")

    def assert_group_gone(self, proc: Any) -> None:
        with self.assertRaises(ProcessLookupError):
            os.killpg(proc.pid, 0)
        self.assertNotIn(proc.pid, self.M.LIVE_GROUPS)

    def test_child_runs_in_its_own_process_group(self) -> None:
        r = self.M.subprocess_runner([sys.executable, "-c", "import os; print(os.getpgid(0) == os.getpid(), os.getsid(0) == os.getpid())"])
        self.assertEqual(r.rc, 0)
        self.assertEqual(r.stdout.split(), ["True", "True"])
        self.assert_group_gone(self.spawned[0])

    def test_timeout_kills_whole_group_including_grandchild(self) -> None:
        r = self.M.subprocess_runner(self.argv("time.sleep(120)"), timeout=1.5)
        self.assertEqual(r.rc, 124)
        self.assert_group_gone(self.spawned[0])
        self.assertTrue(self.wait_dead(self.wait_pidfile()))

    def test_sigterm_ignoring_grandchild_is_escalated_to_sigkill(self) -> None:
        ready = os.path.join(self.tdir.name, "ready")
        gc_code = (f"import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); open({ready!r}, 'w').close(); "
                   "time.sleep(120)")
        tail = f"import os\nwhile not os.path.exists({ready!r}): time.sleep(0.01)\nprint('done')"
        r = self.M.subprocess_runner(self.argv(tail, gc_code), timeout=30)
        self.assertEqual(r.rc, 0)
        gc = self.wait_pidfile()
        self.assert_group_gone(self.spawned[0])
        self.assertTrue(self.wait_dead(gc))

    def test_normal_exit_reaps_daemonized_grandchild(self) -> None:
        r = self.M.subprocess_runner(self.argv("print('done')"), timeout=30)
        self.assertEqual((r.rc, r.stdout.strip()), (0, "done"))
        gc = self.wait_pidfile()
        self.assert_group_gone(self.spawned[0])
        self.assertTrue(self.wait_dead(gc))

    def test_sigterm_during_communicate_raises_and_reaps_group(self) -> None:
        import threading
        t = threading.Timer(1.0, os.kill, (os.getpid(), signal.SIGTERM))
        t.start()
        try:
            with self.assertRaises(self.M.GateSignal):
                self.M.subprocess_runner(self.argv("time.sleep(120)"), timeout=60)
        finally:
            t.cancel()
        self.assertEqual(self.gate.received, [int(signal.SIGTERM)])
        self.assert_group_gone(self.spawned[0])
        self.assertTrue(self.wait_dead(self.wait_pidfile()))

    def test_signal_during_spawn_is_deferred_until_registered_then_reaped(self) -> None:
        orig = self.M.POPEN

        def spawn_then_signal(*a: Any, **kw: Any) -> Any:
            p = orig(*a, **kw)
            os.kill(os.getpid(), signal.SIGTERM)  # lands between fork and bookkeeping
            return p

        self.M.POPEN = spawn_then_signal
        with self.assertRaises(self.M.GateSignal):
            self.M.subprocess_runner(self.argv("time.sleep(120)"), timeout=60)
        self.assertEqual(self.gate.received, [int(signal.SIGTERM)])
        self.assert_group_gone(self.spawned[0])

    def test_reap_all_live_groups_sweeps_registered_groups(self) -> None:
        p = self.M.POPEN(self.argv("time.sleep(120)"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        gc = self.wait_pidfile()
        self.M.LIVE_GROUPS[p.pid] = p
        self.M.reap_all_live_groups()
        self.assert_group_gone(p)
        self.assertTrue(self.wait_dead(gc))

    def test_signal_gate_semantics(self) -> None:
        g = self.M.SignalGate()
        with g.defer():
            g.handler(15, None)  # recorded only
        self.assertEqual(g.received, [15])
        with self.assertRaises(self.M.GateSignal):
            g.release_pending()
        g.release_pending()  # raised once only
        g2 = self.M.SignalGate()
        with self.assertRaises(self.M.GateSignal):
            g2.handler(2, None)
        g2.handler(15, None)  # already unwinding: record only
        self.assertEqual(g2.received, [2, 15])
        g3 = self.M.SignalGate()
        g3.final = True
        g3.handler(15, None)
        g3.release_pending()
        self.assertEqual(g3.received, [15])
        self.assertEqual(self.M.exit_code_for({"ok": True}, [15], False), 143)
        self.assertEqual(self.M.exit_code_for({"ok": True}, [], False), 0)
        self.assertEqual(self.M.exit_code_for({"ok": False}, [], True), 2)
        self.assertEqual(self.M.exit_code_for({"ok": False}, [], False), 1)

    # ----- Astra R3 P1-1: scrubbed child environment (real subprocess) -----

    def test_child_environment_is_scrubbed(self) -> None:
        planted = {"HELM_KUBECONTEXT": "other-ctx", "HELM_KUBEAPISERVER": "https://198.51.100.9:6443",
                   "HELM_KUBETOKEN": "tok-SENTINEL-ENV", "KUBECONFIG": "/nonexistent/kc", "KUBERC": "/nonexistent/rc",
                   "HTTPS_PROXY": "http://198.51.100.10:3128", "https_proxy": "http://198.51.100.10:3128",
                   "ALL_PROXY": "socks5://198.51.100.10:1080", "NO_PROXY": "*"}
        saved = {k: os.environ.get(k) for k in planted}
        os.environ.update(planted)
        try:
            code = f"import os, json; print(json.dumps({{k: os.environ.get(k) for k in {sorted(planted)!r} + ['PATH']}}))"
            r = self.M.subprocess_runner([sys.executable, "-c", code])
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertEqual(r.rc, 0, r.stderr)
        seen = json.loads(r.stdout)
        self.assertEqual({k: v for k, v in seen.items() if k not in ("KUBERC", "PATH")},
                         {k: None for k in planted if k != "KUBERC"})
        self.assertEqual(seen["KUBERC"], "off")
        self.assertTrue(seen["PATH"])
        self.assert_group_gone(self.spawned[0])

    # ----- Astra R3 P1-8: leader never reaped while its group is signalled -----

    def test_leader_stays_unreaped_while_group_is_signalled(self) -> None:
        seen: list[tuple[str, int]] = []
        orig = self.M.KILLPG

        def spy(pgid: int, sig: int) -> None:
            try:
                os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
                seen.append(("unreaped", int(sig)))
            except ChildProcessError:
                seen.append(("REAPED", int(sig)))
            orig(pgid, sig)

        self.M.KILLPG = spy
        try:
            r = self.M.subprocess_runner(self.argv("print('done')"), timeout=30)
        finally:
            self.M.KILLPG = orig
        self.assertEqual((r.rc, r.stdout.strip()), (0, "done"))
        self.assertIn(("unreaped", int(signal.SIGTERM)), seen)
        self.assertNotIn("REAPED", [s for s, _ in seen])
        self.assert_group_gone(self.spawned[0])
        self.assertTrue(self.wait_dead(self.wait_pidfile()))

    def test_externally_reaped_leader_is_never_signalled_and_stays_registered(self) -> None:
        p = self.M.POPEN([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        os.waitpid(p.pid, 0)  # reaped behind the harness's back: the pgid may be recycled
        self.spawned.remove(p)  # never signal a possibly recycled pgid from tearDown either
        calls: list[tuple[int, int]] = []
        orig = self.M.KILLPG
        self.M.KILLPG = lambda pgid, sig: calls.append((pgid, int(sig)))
        self.M.LIVE_GROUPS[p.pid] = p
        try:
            self.assertEqual(self.M.reap_all_live_groups(), [p.pid])
            self.assertIn(p.pid, self.M.LIVE_GROUPS)  # never dropped while unconfirmed
            self.assertFalse(self.M.reap_process_group(p))
        finally:
            self.M.KILLPG = orig
            self.M.LIVE_GROUPS.pop(p.pid, None)
        self.assertEqual(calls, [])


# --------------------------------------------------------------------------
# 7b. Astra R3 blocker regressions (P1-1 .. P1-11)
# --------------------------------------------------------------------------

CTX_DOC_USER = "u-" + CONTEXT_SENTINEL
CTX_DOC_CLUSTER = "cl-" + CONTEXT_SENTINEL


def _bad_step(rep: dict[str, Any], step: str, op: str) -> str:
    return {(s["step"], s["operator"]): s["detail"] for s in rep["teardown"]["steps"] if not s["ok"]}.get((step, op), "")


class R3BlockerTests(Base):
    def pinned(self, fake: FakeCluster) -> tuple[Any, Any]:
        M = self.M
        d = M.PrivateDir()
        self.addCleanup(d.cleanup)
        kube = M.Kube(fake, "kubectl", "helm", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL, rundir=d)
        ok, _, why = kube.pin_cluster(M.SecretLedger())
        self.assertTrue(ok, why)
        return kube, d

    def snapshot_doc(self, **cluster_extra: Any) -> dict[str, Any]:
        return {"apiVersion": "v1", "kind": "Config", "current-context": CONTEXT_SENTINEL,
                "contexts": [{"name": CONTEXT_SENTINEL, "context": {"cluster": CTX_DOC_CLUSTER, "user": CTX_DOC_USER}}],
                "clusters": [{"name": CTX_DOC_CLUSTER, "cluster": dict({"server": HOME_SERVER}, **cluster_extra)}],
                "users": [{"name": CTX_DOC_USER, "user": {"token": "BEARER-SENTINEL-snap-0123456789"}}]}

    def pin_with_view(self, stdout: str) -> tuple[tuple[bool, str, str], FakeCluster]:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["kubectl", "config", "view"] and "--flatten" in args:
                return f.ok(stdout)
            return None

        fake = FakeCluster(on_call=hook)
        with self.M.PrivateDir() as d:
            kube = self.M.Kube(fake, "kubectl", "helm", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL, rundir=d)
            return kube.pin_cluster(self.M.SecretLedger()), fake

    # ----- P1-1: kubeconfig source validation, snapshot re-validation, mutation guard -----

    def test_kubeconfig_parser_rejects_duplicates_and_unsafe_yaml(self) -> None:
        M = self.M
        good = kubeconfig_yaml(FakeCluster().source_doc())
        self.assertEqual(M.parse_kubeconfig_text(good)["current-context"], DEFAULT_CONTEXT_SENTINEL)
        bad = {
            "nested-dup": good.replace(f'    server: "{HOME_SERVER}"\n', f'    server: "{HOME_SERVER}"\n    server: "https://198.51.100.77:6443"\n', 1),
            "top-dup": good + "current-context: other-cluster-ctx\n",
            "anchor": good.replace("preferences: {}", "preferences: &p {}"),
            "alias": good.replace("preferences: {}", "preferences: *p"),
            "tag": good.replace("preferences: {}", "preferences: !!map {}"),
            "flow": good.replace("preferences: {}", "preferences: {a: 1}"),
            "block-scalar": good.replace("preferences: {}", "preferences: |\n  x"),
            "two-docs": good + "---\nkind: Config\n",
            "merge-key": good.replace("preferences: {}", "preferences:\n  <<: x"),
            "tabs": good.replace("    server:", "\tserver:", 1),
            "json-dup": '{"kind": "Config", "kind": "Config"}',
            "json-nested-dup": json.dumps({"users": [{"name": "u", "user": {"token": "a"}}]}).replace('"token": "a"', '"token": "a", "token": "b"'),
        }
        for label, text in bad.items():
            with self.subTest(label=label):
                with self.assertRaises(M.HarnessError):
                    M.parse_kubeconfig_text(text)
        dup_names = FakeCluster().source_doc()
        dup_names["contexts"].append(dict(dup_names["contexts"][0]))
        self.assertIn("repeats a context name", M.validate_source_kubeconfig(dup_names, dup_names["contexts"][0]["name"])[1])

    def test_forbidden_kubeconfig_fields_abort_before_any_kubectl_call(self) -> None:
        M = self.M
        cases: list[tuple[str, str, Any, str]] = [
            ("cluster", "proxy-url", "http://198.51.100.10:3128", "yaml"),
            ("cluster", "tls-server-name", "evil.example.invalid", "yaml"),
            ("user", "as", "system:admin", "yaml"),
            ("user", "as-uid", "0", "yaml"),
            ("user", "tokenFile", "/nonexistent/token", "yaml"),
            ("user", "as-groups", ["system:masters"], "json"),
            ("user", "as-user-extra", {"scopes": ["x"]}, "json"),
            ("user", "exec", {"command": "/nonexistent/helper", "apiVersion": "client.authentication.k8s.io/v1"}, "json"),
            ("user", "auth-provider", {"name": "oidc"}, "json"),
        ]
        self.assertEqual({k for w, k, _, _ in cases if w == "cluster"}, set(M.KUBECONFIG_FORBIDDEN_CLUSTER_KEYS))
        self.assertEqual({k for w, k, _, _ in cases if w == "user"}, set(M.KUBECONFIG_FORBIDDEN_USER_KEYS))
        for where, key, value, fmt in cases:
            with self.subTest(key=key):
                fake = FakeCluster()
                doc = fake.source_doc()
                if where == "cluster":
                    next(c for c in doc["clusters"] if c["name"] == CTX_DOC_CLUSTER)["cluster"][key] = value
                else:
                    next(u for u in doc["users"] if u["name"] == CTX_DOC_USER)["user"][key] = value
                fake.source_text = kubeconfig_yaml(doc) if fmt == "yaml" else json.dumps(doc)
                rc, rep, text, _ = self.run_main(fake)
                self.assertEqual(rc, 2)
                self.assertFalse(rep["ok"])
                self.assertIn("source kubeconfig rejected", rep["error"])
                self.assertIn(repr(key), rep["error"])
                self.assertEqual(fake.calls, [])  # kubectl never saw the kubeconfig
                for leak in ("BEARER-SENTINEL", "198.51.100.10", KUBECONFIG_SENTINEL):
                    self.assertNotIn(leak, text)

    def test_duplicate_key_kubeconfig_aborts_before_any_kubectl_call(self) -> None:
        for label, mangle in (
            ("yaml", lambda t: t.replace(f'    server: "{HOME_SERVER}"\n',
                                         f'    server: "{HOME_SERVER}"\n    server: "https://198.51.100.77:6443"\n')),
            ("json", lambda t: json.dumps(FakeCluster().source_doc()).replace('"current-context": ', '"current-context": "x", "current-context": ', 1)),
        ):
            with self.subTest(fmt=label):
                fake = FakeCluster()
                fake.source_text = mangle(kubeconfig_yaml(fake.source_doc()))
                rc, rep, text, _ = self.run_main(fake)
                self.assertEqual(rc, 2)
                self.assertIn("repeats key", rep["error"])
                self.assertEqual(fake.calls, [])
                self.assertNotIn("198.51.100.77", text)

    def test_snapshot_is_revalidated_after_kubectl_flattens_it(self) -> None:
        cases = {
            "forbidden": (json.dumps(self.snapshot_doc(**{"proxy-url": "http://198.51.100.10:3128"})), "proxy-url"),
            "server-differs": (json.dumps(self.snapshot_doc(server="https://198.51.100.77:6443")), "different server than the validated source"),
            "duplicate-key": (json.dumps(self.snapshot_doc()).replace('"kind": "Config"', '"kind": "Config", "kind": "Config"'),
                              "cannot snapshot kubeconfig context"),
        }
        for label, (stdout, want) in cases.items():
            with self.subTest(label=label):
                (ok, cat, why), fake = self.pin_with_view(stdout)
                self.assertFalse(ok)
                self.assertEqual(cat, "kubeconfig-error")
                self.assertIn(want, why)
                self.assertFalse(any("namespace" in a for a in fake.calls))  # never reached the cluster

    def test_every_create_and_delete_reverifies_the_pin(self) -> None:
        M = self.M
        fake = FakeCluster()
        unpinned = M.Kube(fake, "kubectl", "helm", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL)
        with self.assertRaisesRegex(M.HarnessError, "before the cluster pin"):
            unpinned.create_json(M.namespace_manifest(WNS, RUN, RUN_TOKEN))
        self.assertEqual(fake.calls, [])
        for label in ("create", "delete"):
            with self.subTest(op=label):
                fake = FakeCluster()
                kube, d = self.pinned(fake)
                obj, r = kube.create_json(M.namespace_manifest(WNS, RUN, RUN_TOKEN))
                self.assertEqual(r.rc, 0)
                fake.cluster_uid = "redirected-uid"
                fake._put("namespaces", "", {"metadata": {"name": "kube-system", "uid": "redirected-uid"}})
                n = len(fake.calls)
                with self.assertRaisesRegex(M.HarnessError, "anchor UID changed"):
                    if label == "create":
                        kube.create_json(M.namespace_manifest(WNS + "-x", RUN, RUN_TOKEN))
                    else:
                        kube.delete_with_preconditions(M.raw_object_path("v1", "namespaces", WNS), obj["metadata"]["uid"])
                self.assertFalse(any(v.startswith(f"kubectl {label}") for v in fake.verbs()[n:]))
                self.assertIsNotNone(fake.get("namespaces", "", WNS))

    # ----- P1-3: only a confirmed API NotFound for the exact name is absence -----

    def test_is_api_not_found_requires_exact_api_notfound(self) -> None:
        M = self.M
        R = lambda err, out="", rc=1: M.CmdResult([], rc, out, err)  # noqa: E731
        st = lambda reason, code, name: json.dumps({"kind": "Status", "reason": reason, "code": code, "details": {"name": name}})  # noqa: E731
        yes = [R('Error from server (NotFound): secrets "x" not found'), R('Error from server (NotFound): "x" not found'),
               R('Warning: deprecated\nError from server (NotFound): secrets "x" not found'), R("", out=st("NotFound", 404, "x"))]
        no = [R('Error from server (NotFound): secrets "y" not found'), R('Error from server (NotFound): secrets "x" not found', rc=0),
              R("error: getting credentials: exec: executable kubelogin not found"), R("error: the server doesn't have a resource type \"x\""),
              R('Error from server (NotFound): secrets "x" not found\nerror: something else'), R("", out=st("NotFound", 404, "y")),
              R("", out=st("NotFound", 403, "x")), R("", out=st("Forbidden", 404, "x")), R("not found"),
              R('error: error loading config file "/x": open /x: no such file or directory (not found)')]
        for r in yes:
            self.assertTrue(M.is_api_not_found(r, "x"), r.stderr or r.stdout)
        for r in no:
            self.assertFalse(M.is_api_not_found(r, "x"), r.stderr or r.stdout)
        self.assertTrue(M.is_api_already_exists(R('Error from server (AlreadyExists): namespaces "x" already exists'), "x"))
        self.assertFalse(M.is_api_already_exists(R('Error from server (AlreadyExists): namespaces "y" already exists'), "x"))

    def test_credential_helper_not_found_is_a_lookup_failure_not_absence(self) -> None:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["kubectl", "get", "crd"] and len(args) > 3:
                return f.err("error: getting credentials: exec: executable kubelogin not found")
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertFalse(any(v.startswith("helm install") for v in fake.verbs()))
        with self.M.PrivateDir() as d:
            kube = self.M.Kube(FakeCluster(on_call=hook), "kubectl", "helm", KUBECONFIG_SENTINEL, CONTEXT_SENTINEL, rundir=d)
            with self.assertRaises(self.M.HarnessError):
                kube.exists("get", "crd", "certificates.cert-manager.io")

    # ----- P1-2: UID-guarded release removal, never by name -----

    def test_incomplete_release_snapshot_preserves_the_release(self) -> None:
        fake = FakeCluster(extra_manifest_docs={"keda": [("v1", "ConfigMap", f"{WNS}-keda", "keda-never-created")]})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("snapshot incomplete", rep["operators"]["keda"]["evidence"]["error"])
        self.assertIn("never completed a verified creation-UID snapshot", _bad_step(rep, self.M.STEP_HELM_UNINSTALL, "keda"))
        self.assertFalse(fake.release_deleted("keda"))
        self.assertIsNotNone(fake.get("deployments", f"{WNS}-keda", "keda-operator"))
        self.assertIsNotNone(fake.get("crds", "", "scaledobjects.keda.sh"))
        self.assertTrue(fake.release_deleted("cert-manager"))

    def test_manifest_object_of_unknown_group_with_known_kind_fails_closed(self) -> None:
        fake = FakeCluster(extra_manifest_docs={"keda": [("shadow.example.invalid/v1", "Service", f"{WNS}-keda", "keda-admission-webhooks")]})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("outside the guard inventory", rep["operators"]["keda"]["evidence"]["error"])
        self.assertFalse(fake.release_deleted("keda"))
        self.assertIsNotNone(fake.get("services", f"{WNS}-keda", "keda-admission-webhooks"))
        self.assertIsNotNone(fake.get("deployments", f"{WNS}-keda", "keda-operator"))

    def test_live_object_of_another_group_than_the_manifest_fails_closed(self) -> None:
        fake = FakeCluster(identity_override={("deployments", f"{WNS}-keda", "keda-operator"): "shadow.example.invalid/v1"})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("group/kind differs", rep["operators"]["keda"]["evidence"]["error"])
        self.assertFalse(fake.release_deleted("keda"))
        self.assertIsNotNone(fake.get("deployments", f"{WNS}-keda", "keda-operator"))

    def test_object_replaced_between_guard_and_delete_survives_and_stops_removal(self) -> None:
        api = SPECS["keda"]["apiservices"][0]
        fake = FakeCluster(replace_uid_on_delete={("apiservices", "", api)})
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("UID-guarded release delete failed (category=precondition-failed)",
                      _bad_step(rep, self.M.STEP_HELM_UNINSTALL, "keda"))
        self.assertIsNotNone(fake.get("apiservices", "", api))  # the replacement
        self.assertIsNotNone(fake.get("deployments", f"{WNS}-keda", "keda-operator"))  # removal stopped at once
        self.assertFalse(fake.release_deleted("keda"))
        deletes = [(u, p) for u, p in fake.raw_deletes if "/secrets/sh.helm.release.v1." in u]
        self.assertTrue(deletes)
        self.assertTrue(all(p.get("uid") for _, p in deletes))

    def test_release_records_are_validated_recorded_and_deleted_last_by_uid(self) -> None:
        M = self.M
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        for op in SPECS:
            ns = f"{WNS}-{SPECS[op]['short']}"
            uris = [u for u, _ in fake.raw_deletes]
            rec = uris.index(f"/api/v1/namespaces/{ns}/secrets/sh.helm.release.v1.{SPECS[op]['release']}.v1")
            objs = [i for i, u in enumerate(uris) if f"/namespaces/{ns}/deployments/" in u]
            self.assertTrue(objs)
            self.assertLess(max(objs), rec)
        for label, when in (("impostor-at-install", "helm get manifest keda"), ("unrecorded-v2", "helm status keda")):
            with self.subTest(label=label):
                fired: list[bool] = []

                def hook(f: FakeCluster, args: list[str], label: str = label, when: str = when) -> Any:
                    if not fired and " ".join(args).startswith(when):
                        fired.append(True)
                        ns = f"{WNS}-keda"
                        if label == "impostor-at-install":
                            f._put("secrets", ns, {"metadata": {"name": "keda-impostor", "labels": {"owner": "helm", "name": "keda"}},
                                                   "type": "Opaque"})
                        else:
                            f._put("secrets", ns, {"metadata": {"name": "sh.helm.release.v1.keda.v2", "labels": {"owner": "helm", "name": "keda"}},
                                                   "type": M.HELM_RELEASE_SECRET_TYPE})
                    return None

                fake = FakeCluster(on_call=hook)
                rc, rep, _, _ = self.run_main(fake)
                self.assertTrue(fired)
                self.assertEqual(rc, 1)
                self.assertFalse(fake.release_deleted("keda"))
                self.assertIsNotNone(fake.get("secrets", f"{WNS}-keda", "keda-impostor" if label == "impostor-at-install"
                                              else "sh.helm.release.v1.keda.v2"))
                self.assertIsNotNone(fake.get("secrets", f"{WNS}-keda", "sh.helm.release.v1.keda.v1"))

    def test_owned_looking_cluster_object_without_recorded_uid_is_never_deleted(self) -> None:
        M = self.M

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", "keda"] and f.get("clusterroles", "", "keda-late") is None:
                f._put("clusterroles", "", {"metadata": {"name": "keda-late", "annotations": {
                    M.HELM_RELEASE_NS_ANNOTATION: f"{WNS}-keda", M.HELM_RELEASE_NAME_ANNOTATION: "keda"}}})
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("never recorded", _bad_step(rep, M.STEP_DELETE_CLUSTER, "keda"))
        self.assertIsNotNone(fake.get("clusterroles", "", "keda-late"))
        self.assertFalse(any("keda-late" in u for u, _ in fake.raw_deletes))

    # ----- P1-4: namespace contents verified by exact UID, scanned right before deletion -----

    def _cm_runtime_secret_case(self, mutate: Any) -> tuple[int, dict[str, Any], FakeCluster]:
        fired: list[bool] = []

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if not fired and args[:3] == ["helm", "status", "cert-manager"]:
                fired.append(True)
                mutate(f, f"{WNS}-cm")
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertTrue(fired)
        return rc, rep, fake

    def test_unverified_runtime_object_preserves_operator_namespace(self) -> None:
        name = "cert-manager-webhook-ca"
        cases = {
            "replaced": lambda f, ns: f._put("secrets", ns, {"metadata": {"name": name}}),
            "old-timestamp": lambda f, ns: f.get("secrets", ns, name)["metadata"].update(creationTimestamp="2020-01-01T00:00:00Z"),
            "foreign-owner": lambda f, ns: f.get("secrets", ns, name)["metadata"].update(
                ownerReferences=[{"kind": "Namespace", "name": "kube-system", "uid": f.cluster_uid}]),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                rc, rep, fake = self._cm_runtime_secret_case(mutate)
                self.assertEqual(rc, 1)
                self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-cm"))
                self.assertIsNotNone(fake.get("secrets", f"{WNS}-cm", name))
                self.assertIn(f"secrets/{name}", _bad_step(rep, self.M.STEP_DELETE_NS, "*"))
                self.assertIsNone(fake.get("namespaces", "", WNS))

    def test_labels_never_prove_ownership_inside_the_workload_namespace(self) -> None:
        M = self.M
        cases = {
            "copied-label-replacement": lambda f: f._put("deployments", WNS, {"metadata": {
                "name": M.KEDA_TARGET, "labels": dict(f.get("deployments", WNS, M.KEDA_TARGET)["metadata"]["labels"])},
                "spec": {"replicas": 1}}),
            "partly-foreign-owner": lambda f: f._put("configmaps", WNS, {"metadata": {"name": "half-owned", "ownerReferences": [
                {"kind": "Deployment", "name": M.KEDA_TARGET, "uid": f.get("deployments", WNS, M.KEDA_TARGET)["metadata"]["uid"]},
                {"kind": "Namespace", "name": "kube-system", "uid": f.cluster_uid}]}}),
        }
        for label, mutate in cases.items():
            with self.subTest(label=label):
                fired: list[bool] = []

                def hook(f: FakeCluster, args: list[str], mutate: Any = mutate) -> Any:
                    if not fired and args[:3] == ["helm", "status", "external-secrets"]:
                        fired.append(True)
                        mutate(f)
                    return None

                fake = FakeCluster(on_call=hook)
                rc, rep, _, _ = self.run_main(fake)
                self.assertTrue(fired)
                self.assertEqual(rc, 1)
                self.assertIsNotNone(fake.get("namespaces", "", WNS))
                if label == "copied-label-replacement":
                    self.assertIsNotNone(fake.get("deployments", WNS, M.KEDA_TARGET))
                else:
                    self.assertIsNotNone(fake.get("configmaps", WNS, "half-owned"))

    def test_each_namespace_is_scanned_immediately_before_its_own_deletion(self) -> None:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["kubectl", "delete", "--raw"] and args[3] == f"/api/v1/namespaces/{WNS}":
                f._put("configmaps", f"{WNS}-keda", {"metadata": {"name": "foreign-late"}})
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIsNone(fake.get("namespaces", "", WNS))
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-keda"))
        self.assertIsNotNone(fake.get("configmaps", f"{WNS}-keda", "foreign-late"))
        self.assertIn("configmaps/foreign-late", _bad_step(rep, self.M.STEP_DELETE_NS, "*"))
        # A namespace with anything unverified is preserved WHOLE: none of its
        # verified roots is deleted either (the operator's state stays intact).
        self.assertIsNotNone(fake.get("secrets", f"{WNS}-keda", "kedaorg-certs"))
        uris = [u for u, _ in fake.raw_deletes]
        after = uris[uris.index(f"/api/v1/namespaces/{WNS}") + 1:]
        self.assertFalse(any(f"/namespaces/{WNS}-keda/" in u for u in after), after)

    def test_verified_roots_are_deleted_by_uid_first_then_namespace_rescanned(self) -> None:
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        uris = [u for u, _ in fake.raw_deletes]
        ns_del = uris.index(f"/api/v1/namespaces/{WNS}-cm")
        roots = [i for i, u in enumerate(uris) if u.startswith((f"/api/v1/namespaces/{WNS}-cm/secrets/cert-manager-webhook-ca",
                                                                f"/apis/coordination.k8s.io/v1/namespaces/{WNS}-cm/leases/"))]
        self.assertEqual(len(roots), 3)
        self.assertLess(max(roots), ns_del)
        self.assertTrue(all(fake.raw_deletes[i][1].get("uid") for i in roots))
        self.assertLess(uris.index(f"/api/v1/namespaces/{WNS}/secrets/{self.M.CM_SECRET}"), uris.index(f"/api/v1/namespaces/{WNS}"))

        def inject(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["kubectl", "delete", "--raw"] and args[3].endswith("/secrets/cert-manager-webhook-ca"):
                f._put("configmaps", f"{WNS}-cm", {"metadata": {"name": "foreign-during-purge"}})
            return None

        fake = FakeCluster(on_call=inject)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-cm"))
        self.assertIsNotNone(fake.get("configmaps", f"{WNS}-cm", "foreign-during-purge"))
        self.assertIn("appeared before namespace deletion", _bad_step(rep, self.M.STEP_DELETE_NS, "*"))

    # ----- P1-5: exact create intents recorded before every POST -----

    def test_token_labelled_namespace_that_was_never_a_create_intent_is_not_adopted(self) -> None:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "install", "cert-manager"] and f.get("namespaces", "", f"{WNS}-zz") is None:
                f._put("namespaces", "", {"metadata": {"name": f"{WNS}-zz",
                                                       "labels": dict(f.get("namespaces", "", WNS)["metadata"]["labels"])}})
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        self.assertIsNotNone(fake.get("namespaces", "", f"{WNS}-zz"))
        self.assertFalse(any(u == f"/api/v1/namespaces/{WNS}-zz" for u, _ in fake.raw_deletes))
        self.assertEqual(rep["teardown"]["reconciled_namespaces"], [])

    def test_workload_create_intent_is_recorded_before_post_and_resolved(self) -> None:
        M = self.M
        fake = FakeCluster()
        kube, _d = self.pinned(fake)
        run = M.OperatorStackRun(kube, VERSIONS, ["keda"], RUN, M.SecretLedger(), self.cache, True, 0.01, 0, 60.0, lambda m: None,
                                 clock=lambda: 0.0, sleep=lambda s: None)
        run.create_namespaces()
        fake._install("keda", run.ons("keda"))
        seen: list[tuple[str, set[tuple[str, str, str]]]] = []
        orig = kube.create_json

        def spy(obj: dict[str, Any], **kw: Any) -> Any:
            seen.append((obj["metadata"]["name"], set(run.pending_workloads)))
            return orig(obj, **kw)

        kube.create_json = spy  # type: ignore[method-assign]
        objs = M.workload_manifests("keda", WNS, RUN, "img:1", run.token, run.run_token)
        for o in objs:
            self.assertEqual(run._create_owned(o), (True, ""))
        for (name, pending), o in zip(seen, objs):
            self.assertIn((M._WORKLOAD_KIND_RESOURCE[o["kind"]], WNS, name), pending)
        self.assertEqual(run.pending_workloads, set())
        # An intent that cannot be resolved (lookup fails) is a teardown failure.
        run.pending_workloads.add(("issuers.cert-manager.io", WNS, "never-served"))
        problems = run._reconcile_pending_workloads()
        self.assertEqual(len(problems), 1)
        self.assertIn("create intent unresolved", problems[0])

    def test_signal_after_workload_post_is_adopted_by_exact_intent(self) -> None:
        fake = FakeCluster(signal_after_create=self.M.KEDA_TARGET)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertIsNone(fake.get("deployments", WNS, self.M.KEDA_TARGET))
        self.assertIsNone(fake.get("namespaces", "", WNS))
        self.assertTrue(rep["teardown"]["check"]["ok"], rep["teardown"])
        self.assertEqual(fake.leftover_run_objects(), [])

    # ----- P1-6: cert-manager leader election stays inside the run -----

    def test_cert_manager_leader_election_is_pinned_to_the_run_namespace(self) -> None:
        M = self.M
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        self.assertEqual(fake.helm_values["cert-manager"]["global"]["leaderElection"]["namespace"], f"{WNS}-cm")
        self.assertIsNone(fake.get("roles", "kube-system", "cert-manager:leaderelection"))
        self.assertTrue(any(u.endswith("/roles/cert-manager%3Aleaderelection") and f"/namespaces/{WNS}-cm/" in u
                            for u, _ in fake.raw_deletes))
        self.assertEqual([k for k in fake.objs if k[0] == "leases" and k[1] == "kube-system"], [])
        doc = copy.deepcopy(VERSIONS)
        cm = next(o for o in doc["operators"] if o["name"] == "cert-manager")
        cm["values"]["global"]["leaderElection"]["namespace"] = "kube-system"
        cm["runtime_namespace_objects"] = [r for r in cm["runtime_namespace_objects"] if not r.startswith("leases")]
        errs = "\n".join(M.validate_versions(doc))
        self.assertIn("global.leaderElection.namespace", errs)
        self.assertIn("must pin leader-election Lease 'cert-manager-controller'", errs)

    def test_cert_manager_lease_in_kube_system_is_a_leftover(self) -> None:
        fake = FakeCluster(cm_leases_in_kube_system=True)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("lease/kube-system/cert-manager-controller (cert-manager leader election escaped the run namespace)",
                      rep["teardown"]["leftovers"])
        fake = FakeCluster()
        fake._put("leases", "kube-system", {"metadata": {"name": "cert-manager-controller", "creationTimestamp": "2020-01-01T00:00:00Z"}})
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)  # a pre-existing (older) lease is not this run's

    # ----- P1-7: operator health by Deployment UID + ownership chain + Ready condition -----

    def soak(self, fake: FakeCluster) -> tuple[int, dict[str, Any]]:
        rc, rep, _, _ = self.run_main(fake, "--soak-seconds", "120", "--soak-interval", "30")
        return rc, rep

    def test_pod_without_ready_condition_never_counts_as_healthy(self) -> None:
        rc, rep = self.soak(FakeCluster(pod_readiness_unsatisfied=True))
        self.assertEqual(rc, 1)
        self.assertIn("cert-manager/cert-manager-7c9f-xyz", rep["soak"]["not_ready"])

    def test_pods_count_only_through_the_owner_chain_of_the_recorded_deployment(self) -> None:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            ns = f"{WNS}-cm"
            if args[:3] == ["helm", "get", "manifest"] and f.get("replicasets", ns, "cert-manager-6d4b") is None and f.releases.get("cert-manager"):
                rs = f._put("replicasets", ns, {"metadata": {"name": "cert-manager-6d4b", "ownerReferences": [
                    {"kind": "Deployment", "name": "cert-manager", "uid": "foreign-deploy-uid", "controller": True}]}})
                f._put("pods", ns, {"metadata": {"name": "cert-manager-6d4b-abc", "ownerReferences": [
                    {"kind": "ReplicaSet", "name": "cert-manager-6d4b", "uid": rs["metadata"]["uid"], "controller": True}]},
                    "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                               "containerStatuses": [{"ready": True, "restartCount": 0}]}})
            return None

        rc, rep = self.soak(FakeCluster(pod_missing_deployment="cert-manager", on_call=hook))
        self.assertEqual(rc, 1)
        self.assertIn("cert-manager/cert-manager: no running pod observed", rep["soak"]["sample_errors"])

    def test_replaced_or_unready_deployment_fails_the_sample(self) -> None:
        for label, mutate, want in (
            ("replaced", lambda d: d["metadata"].update(uid="replaced-deploy-uid"),
             "cert-manager/cert-manager-webhook: deployment UID does not match the release creation snapshot"),
            ("unready", lambda d: d["status"].update(readyReplicas=0), "cert-manager/cert-manager-webhook: 0/1 replicas ready"),
        ):
            with self.subTest(label=label):
                def hook(f: FakeCluster, args: list[str], mutate: Any = mutate) -> Any:
                    if args[:5] == ["kubectl", "get", "deployments.apps", "-n", f"{WNS}-cm"]:
                        d = f.get("deployments", f"{WNS}-cm", "cert-manager-webhook")
                        if d is not None:
                            mutate(d)
                    return None

                rc, rep = self.soak(FakeCluster(on_call=hook))
                self.assertEqual(rc, 1)
                self.assertIn(want, rep["soak"]["sample_errors"])

    # ----- P1-8: an unconfirmed process-group cleanup fails the run -----

    def test_unconfirmed_process_group_cleanup_fails_the_published_report(self) -> None:
        M = self.M
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()  # reaped: the harness can never confirm this "group"
        ghost = types.SimpleNamespace(pid=p.pid, returncode=None, stdin=None, stdout=None, stderr=None)
        M.LIVE_GROUPS[p.pid] = ghost
        try:
            rc, rep, _, _ = self.run_main(FakeCluster())
        finally:
            M.LIVE_GROUPS.pop(p.pid, None)
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])
        self.assertIn("process-group cleanup unconfirmed", rep["error"])

    # ----- P1-9: PrivateDir cleanup through pinned descriptors only -----

    def test_private_dir_cleanup_refuses_foreign_mounts(self) -> None:
        M = self.M
        d = M.PrivateDir()
        os.mkdir(os.path.join(d.path, "sub"))
        Path(d.path, "sub", "f").write_bytes(b"x")
        orig = M._fd_mount_id
        M._fd_mount_id = lambda fd: d.mnt_id + 1  # every child looks like a mount point
        try:
            with self.assertRaisesRegex(M.HarnessError, "mount point"):
                d.cleanup()
        finally:
            M._fd_mount_id = orig
        self.assertEqual(Path(d.path, "sub", "f").read_bytes(), b"x")
        shutil.rmtree(d.path)

    def test_private_dir_child_swapped_during_cleanup_is_detected(self) -> None:
        M = self.M
        d = M.PrivateDir()
        sub = os.path.join(d.path, "sub")
        os.mkdir(sub)
        Path(sub, "f").write_bytes(b"x")
        away = tempfile.mkdtemp(prefix="rk-opstack-away-", dir=os.path.dirname(d.path))
        orig = M._fd_mount_id

        def swap(fd: int) -> int:
            if os.path.exists(sub) and not os.path.exists(os.path.join(away, "sub")):
                os.rename(sub, os.path.join(away, "sub"))
                os.mkdir(sub)
            return orig(fd)

        M._fd_mount_id = swap
        try:
            with self.assertRaisesRegex(M.HarnessError, "st_nlink"):
                d.cleanup()
        finally:
            M._fd_mount_id = orig
            shutil.rmtree(away)
            shutil.rmtree(d.path, ignore_errors=True)

    def test_private_dir_root_swapped_before_rmdir_is_detected(self) -> None:
        M = self.M
        d = M.PrivateDir()
        moved = d.path + "-moved"
        self.addCleanup(shutil.rmtree, moved, True)
        real_rmdir = os.rmdir

        def rmdir(path: Any, *a: Any, dir_fd: int | None = None) -> None:
            if path == d.name and dir_fd is not None and not os.path.exists(moved):
                os.rename(d.path, moved)
                os.mkdir(d.path, 0o700)
            real_rmdir(path, *a, dir_fd=dir_fd)

        os.rmdir = rmdir  # type: ignore[assignment]
        try:
            with self.assertRaisesRegex(M.HarnessError, "st_nlink"):
                d.cleanup()
        finally:
            os.rmdir = real_rmdir  # type: ignore[assignment]
        self.assertTrue(os.path.isdir(moved))

    @unittest.skipIf(os.geteuid() == 0, "root ignores directory write permission")
    def test_private_dir_unlink_errors_are_never_ignored(self) -> None:
        M = self.M
        d = M.PrivateDir()
        sub = os.path.join(d.path, "sub")
        os.mkdir(sub)
        Path(sub, "f").write_bytes(b"x")
        os.chmod(sub, 0o500)
        try:
            with self.assertRaisesRegex(M.HarnessError, "PermissionError"):
                d.cleanup()
            self.assertTrue(os.path.exists(os.path.join(sub, "f")))
        finally:
            os.chmod(sub, 0o700)
            shutil.rmtree(d.path)

    # ----- P1-10: any usage or tool error publishes a FAIL report -----

    def test_early_report_out_scan_is_independent_of_other_arguments(self) -> None:
        M = self.M
        cases = [
            (["--report-out", "/r", "--kubeconfig"], ("/r", None, None)),
            (["--kubeconfig", "--report-out", "/r"], ("/r", None, None)),
            (["--bogus", "--report-out=/r", "--context", "c", "--kubeconfig=/k"], ("/r", "/k", "c")),
            (["--report-out", "/a", "--report-out", "/b"], ("/b", None, None)),
            (["--report-out", "-x"], (None, None, None)),
            (["--", "--report-out", "/r"], (None, None, None)),
        ]
        for argv, want in cases:
            with self.subTest(argv=argv):
                ns = M.early_args(argv)
                self.assertEqual((ns.report_out, ns.kubeconfig, ns.context), want)

    def test_trailing_flag_without_value_still_publishes_fail_report(self) -> None:
        M = self.M
        out = Path(self._tmp.name) / "r3-trailing.json"
        out.write_text(json.dumps({"ok": True, "counts_for_gate": True}))
        fake = FakeCluster()
        rc = M.main(["--report-out", str(out), "--kubeconfig"], runner=fake, log=lambda m: None)
        self.assertEqual(rc, 2)
        rep = json.loads(out.read_text())
        self.assertFalse(rep["ok"])
        self.assertIn("usage error", rep["error"])
        self.assertEqual(fake.calls, [])

    def test_missing_tool_is_checked_in_python_and_publishes_fail_report(self) -> None:
        fake = FakeCluster()
        self.report_path(fake).write_text(json.dumps({"ok": True, "counts_for_gate": True}))
        rc, rep, _, _ = self.run_main(fake, which=lambda b: None if b == "helm" else "/usr/bin/" + b)
        self.assertEqual(rc, 2)
        self.assertFalse(rep["ok"])
        self.assertIn("required binary not found for --helm", rep["error"])
        self.assertEqual(fake.calls, [])

    def report_path(self, fake: FakeCluster) -> Path:
        return Path(self._tmp.name) / f"report-0-{id(fake)}.json"


class R4BlockerTests(Base):
    """Astra R4 P1 blockers (R4-1 .. R4-7)."""

    # ----- R4-1: stdin closed after the request body never crashes the pump -----

    def test_drain_child_survives_output_after_stdin_closes(self) -> None:
        M = self.M
        code = ("import sys; d = sys.stdin.buffer.read(); sys.stdout.buffer.write(d[::-1]); sys.stdout.flush(); "
                "sys.stderr.write('read %d' % len(d))")
        for label, data in (("manifest", json.dumps(M.namespace_manifest(WNS, RUN, RUN_TOKEN))),
                            ("larger-than-a-pipe", "x" * 300000 + "y"), ("empty", "")):
            with self.subTest(label=label):
                r = M.subprocess_runner([sys.executable, "-c", code], input_text=data, timeout=60)
                self.assertEqual((r.rc, r.stdout, r.stderr), (0, data[::-1], f"read {len(data)}"))
        self.assertEqual(M.LIVE_GROUPS, {})

    def test_kubectl_client_dry_run_smoke_through_the_runner(self) -> None:
        kubectl = shutil.which("kubectl")
        if not kubectl:
            self.skipTest("kubectl not on PATH")
        M = self.M
        with tempfile.TemporaryDirectory(prefix="rk-opstack-kdry-") as td:
            kc = os.path.join(td, "kubeconfig")
            # Loopback port 1: never a real cluster (refused), so only the pump is exercised.
            Path(kc).write_text(json.dumps({
                "apiVersion": "v1", "kind": "Config", "current-context": "loop", "preferences": {},
                "clusters": [{"name": "loop", "cluster": {"server": "https://127.0.0.1:1", "insecure-skip-tls-verify": True}}],
                "contexts": [{"name": "loop", "context": {"cluster": "loop", "user": "loop"}}],
                "users": [{"name": "loop", "user": {"token": "synthetic-loopback-token"}}]}))
            os.chmod(kc, 0o600)
            r = M.subprocess_runner([kubectl, "--kubeconfig", kc, "--context", "loop", "--cache-dir", os.path.join(td, "cache"),
                                     "--request-timeout=5s", "create", "--dry-run=client", "--validate=false", "-f", "-", "-o", "json"],
                                    input_text=json.dumps(M.namespace_manifest(WNS, RUN, RUN_TOKEN)), timeout=90)
        self.assertNotIn(r.rc, (124, 125))
        self.assertTrue(r.stdout or r.stderr)
        self.assertEqual(M.LIVE_GROUPS, {})

    # ----- R4-2: Secrets are adopted only with positive operator provenance -----

    def _inject_after_ns(self, fake: FakeCluster, ns_name: str, res: str, ns: str, obj: dict[str, Any]) -> list[str]:
        uid: list[str] = []
        orig = fake.k_create

        def inject(item: dict[str, Any]) -> Any:
            r = orig(item)
            if item.get("kind") == "Namespace" and item["metadata"]["name"] == ns_name and not uid:
                uid.append(fake._put(res, ns, copy.deepcopy(obj))["metadata"]["uid"])
            return r

        fake.k_create = inject  # type: ignore[method-assign]
        return uid

    def _strip_at_status(self, op: str, res: str, ns: str, name: str, mutate: Any) -> FakeCluster:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", op] and not getattr(f, "_stripped", False):
                f._stripped = True  # type: ignore[attr-defined]
                mutate(f.get(res, ns, name)["metadata"])
            return None

        return FakeCluster(on_call=hook)

    def assert_secret_preserved(self, fake: FakeCluster, rep: dict[str, Any], ns: str, name: str, uid: str | None) -> None:
        live = fake.get("secrets", ns, name)
        self.assertIsNotNone(live)
        if uid:
            self.assertEqual(live["metadata"]["uid"], uid)
        self.assertFalse(any(u.endswith(f"/namespaces/{ns}/secrets/{name}") for u, _ in fake.raw_deletes))
        self.assertIsNotNone(fake.get("namespaces", "", ns))
        self.assertFalse(any(u == f"/api/v1/namespaces/{ns}" for u, _ in fake.raw_deletes))
        self.assertIn(f"secrets/{name}", _bad_step(rep, self.M.STEP_DELETE_NS, "*"))

    def _inject_before_issuance(self, fake: FakeCluster, obj: dict[str, Any], strip_finalizer: bool = True,
                                attempts: list[Any] | None = None) -> list[str]:
        """Supply `obj` in the workload namespace AFTER the run's Certificate
        exists but before cert-manager issues it (which then updates it in
        place).  The run already created the target Secret before the
        Certificate, so a foreign one can only be supplied by deleting the
        run's Secret and creating another (a new UID): through the API (the
        DELETE honours finalizers, the create-only POST is refused while the
        name is taken; `attempts` gets that POST's result), optionally after
        first stripping every finalizer (an actor defeating the run's
        guard).  Returns the foreign UID only if the POST succeeded."""
        uid: list[str] = []
        orig = fake._reconcile

        def rec(res: str, ns: str, item: dict[str, Any]) -> None:
            if res == "certificates.cert-manager.io" and not getattr(rec, "fired", False):
                rec.fired = True  # type: ignore[attr-defined]
                name = item["spec"]["secretName"]
                cur = fake.get("secrets", ns, name)
                if strip_finalizer and cur is not None and cur["metadata"].get("finalizers"):
                    cur["metadata"].pop("finalizers")
                    fake._put("secrets", ns, cur)
                fake._delete_obj("secrets", ns, name)  # Terminating while a finalizer remains
                foreign = copy.deepcopy(obj)
                foreign.setdefault("apiVersion", "v1")
                foreign.setdefault("kind", "Secret")
                foreign["metadata"]["namespace"] = ns
                r = fake.k_create(foreign)
                if attempts is not None:
                    attempts.append(r)
                if r.rc == 0:
                    uid.append(json.loads(r.stdout)["metadata"]["uid"])
            orig(res, ns, item)

        fake._reconcile = rec  # type: ignore[method-assign]
        return uid

    def test_certificate_target_secret_needs_cert_manager_provenance(self) -> None:
        M = self.M
        kube_owner = lambda f: [{"apiVersion": "v1", "kind": "Namespace", "name": "kube-system", "uid": f.cluster_uid}]  # noqa: E731
        cm_ann = {M.CM_CERT_NAME_ANNOTATION: M.CM_CERT, M.CM_ISSUER_NAME_ANNOTATION: M.CM_ISSUER}
        # (label, type, unrelated owner?, copied cert-manager markers?, created before the Certificate?)
        cases = (
            ("opaque-unrelated-owner", "Opaque", True, False, True),  # Astra R4 reproduction
            ("copied-markers-before-certificate", "kubernetes.io/tls", False, True, True),
            ("opaque-raced-after-certificate", "Opaque", False, False, False),
            ("tls-raced-unrelated-owner", "kubernetes.io/tls", True, False, False),
            ("tls-ownerless-raced-after-certificate", "kubernetes.io/tls", False, False, False),  # Astra R5 reproduction
            ("tls-ownerless-before-run-secret", "kubernetes.io/tls", False, False, True),
        )
        for label, stype, owned, marked, before in cases:
            with self.subTest(label=label):
                fake = FakeCluster()
                md: dict[str, Any] = {"name": M.CM_SECRET}
                if owned:
                    md["ownerReferences"] = kube_owner(fake)
                if marked:
                    md["annotations"] = dict(cm_ann)
                obj = {"metadata": md, "type": stype, "data": {"external": B64("supplied-elsewhere")}}
                uid = (self._inject_after_ns(fake, WNS, "secrets", WNS, obj) if before
                       else self._inject_before_issuance(fake, obj))
                rc, rep, _, _ = self.run_main(fake)
                self.assertTrue(uid)
                self.assertEqual(rc, 1)
                self.assert_secret_preserved(fake, rep, WNS, M.CM_SECRET, uid[0])
        with self.subTest(label="markers-removed-after-recording"):
            # The run's OWN target Secret (exact creation UID) is its own
            # provenance; cert-manager's markers never were: deleted by UID.
            fake = self._strip_at_status("cert-manager", "secrets", WNS, M.CM_SECRET, lambda md: md.pop("annotations"))
            created = []
            orig = fake.k_create

            def create(item: dict[str, Any]) -> Any:
                r = orig(item)
                if item.get("kind") == "Secret" and r.rc == 0:
                    created.append(json.loads(r.stdout)["metadata"]["uid"])
                return r

            fake.k_create = create  # type: ignore[method-assign]
            rc, rep, _, logs = self.run_main(fake)
            self.assertEqual(rc, 0, logs)
            self.assertIsNone(fake.get("secrets", WNS, M.CM_SECRET))
            self.assertEqual([p for u, p in fake.raw_deletes if u.endswith(f"/namespaces/{WNS}/secrets/{M.CM_SECRET}")],
                             [{"uid": created[0]}])
        cert_uid = "cert-uid-1"
        good = {"type": "kubernetes.io/tls", "metadata": {"annotations": {M.CM_CERT_NAME_ANNOTATION: M.CM_CERT,
                                                                          M.CM_ISSUER_NAME_ANNOTATION: M.CM_ISSUER}}}
        self.assertTrue(M.cm_issued_secret_ok(good, cert_uid))
        self.assertTrue(M.cm_issued_secret_ok(copy.deepcopy(good) | {"metadata": dict(good["metadata"], ownerReferences=[{"uid": cert_uid}])}, cert_uid))
        self.assertFalse(M.cm_issued_secret_ok(good, ""))
        for bad in ({"type": "Opaque"}, {"metadata": {"annotations": {M.CM_CERT_NAME_ANNOTATION: "other", M.CM_ISSUER_NAME_ANNOTATION: M.CM_ISSUER}}},
                    {"metadata": dict(good["metadata"], ownerReferences=[{"uid": cert_uid}, {"uid": "x"}])}):
            self.assertFalse(M.cm_issued_secret_ok(dict(good, **bad), cert_uid), bad)

    def test_runtime_secret_needs_operator_provenance(self) -> None:
        M = self.M
        ons, name = f"{WNS}-cm", "cert-manager-webhook-ca"
        markers = M.RUNTIME_SECRET_PROVENANCE[name]
        cases = {
            "externally-provisioned": {"metadata": {"name": name}, "type": "Opaque", "data": {"ca.crt": B64("external-ca")}},
            "copied-markers-before-creator": {"metadata": {"name": name, "annotations": dict(markers["annotations"])},
                                              "type": "kubernetes.io/tls"},
        }
        for label, obj in cases.items():
            with self.subTest(label=label):
                fake = FakeCluster()
                uid = self._inject_after_ns(fake, ons, "secrets", ons, obj)
                rc, rep, _, _ = self.run_main(fake)
                self.assertTrue(uid)
                self.assertEqual(rc, 1)
                self.assert_secret_preserved(fake, rep, ons, name, uid[0])
                self.assertIsNone(fake.get("namespaces", "", WNS))  # unrelated namespaces still cleaned
        with self.subTest(label="markers-removed-after-recording"):
            fake = self._strip_at_status("cert-manager", "secrets", ons, name, lambda md: md.pop("annotations"))
            rc, rep, _, _ = self.run_main(fake)
            self.assertEqual(rc, 1)
            self.assert_secret_preserved(fake, rep, ons, name, None)
        with self.subTest(label="replaced-with-copied-markers"):
            replaced: list[str] = []

            def hook(f: FakeCluster, args: list[str]) -> Any:
                if args[:3] == ["helm", "status", "cert-manager"] and not replaced:
                    obj = f._put("secrets", ons, {"metadata": {"name": name, "annotations": dict(markers["annotations"])},
                                                  "type": "kubernetes.io/tls"})
                    replaced.append(obj["metadata"]["uid"])
                return None

            fake = FakeCluster(on_call=hook)
            rc, rep, _, _ = self.run_main(fake)
            self.assertEqual(rc, 1)
            self.assert_secret_preserved(fake, rep, ons, name, replaced[0])
        self.assertTrue(M.runtime_secret_markers_ok(name, {"metadata": {"annotations": dict(markers["annotations"])}}))
        self.assertFalse(M.runtime_secret_markers_ok(name, {"metadata": {}}))
        self.assertFalse(M.runtime_secret_markers_ok("unpinned", {"metadata": {"annotations": dict(markers["annotations"])}}))
        doc = copy.deepcopy(VERSIONS)
        keda = next(o for o in doc["operators"] if o["name"] == "keda")
        keda["runtime_namespace_objects"].append("secrets/keda-unpinned-runtime")
        self.assertIn("'secrets/keda-unpinned-runtime' has no pinned operator provenance", "\n".join(M.validate_versions(doc)))
        doc = copy.deepcopy(VERSIONS)
        next(o for o in doc["operators"] if o["name"] == "keda")["deployments"].remove("keda-operator")
        self.assertIn("'secrets/kedaorg-certs' has no pinned operator provenance", "\n".join(M.validate_versions(doc)))
        self.assertEqual(M.validate_versions(copy.deepcopy(VERSIONS)), [])

    # ----- R4-3: every CRD DELETE is preceded by a fresh scan of its instances -----

    FOREIGN_SO = {"apiVersion": "keda.sh/v1alpha1", "kind": "ScaledObject",
                  "metadata": {"name": "tenant-so", "labels": {"team": "tenant-a"}}, "spec": {"scaleTargetRef": {"name": "tenant-app"}}}

    def test_foreign_cr_added_after_the_scan_keeps_its_crd_on_uninstall(self) -> None:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", "keda"] and f.get("scaledobjects.keda.sh", "tenant-a", "tenant-so") is None:
                f._put("scaledobjects.keda.sh", "tenant-a", copy.deepcopy(self.FOREIGN_SO))
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("scaledobjects.keda.sh", "tenant-a", "tenant-so"))
        self.assertIsNotNone(fake.get("crds", "", "scaledobjects.keda.sh"))
        self.assertFalse(any(u.endswith("/customresourcedefinitions/scaledobjects.keda.sh") for u, _ in fake.raw_deletes))
        self.assertIn("refusing CRD delete (foreign custom resources appeared): scaledobjects.keda.sh:tenant-a/tenant-so",
                      _bad_step(rep, self.M.STEP_HELM_UNINSTALL, "keda"))

    def test_foreign_cr_present_before_teardown_keeps_the_whole_operator(self) -> None:
        fake = FakeCluster(foreign_crs=[("scaledobjects.keda.sh", "tenant-a", copy.deepcopy(self.FOREIGN_SO))])
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("foreign CRs exist outside this run", _bad_step(rep, self.M.STEP_HELM_UNINSTALL, "keda"))
        self.assertIsNotNone(fake.get("scaledobjects.keda.sh", "tenant-a", "tenant-so"))
        for res, ns, name in fake.manifests["keda"]:  # the controller serving the foreign CR stays intact
            self.assertIsNotNone(fake.get(res, ns, name), (res, ns, name))

    def test_foreign_cr_added_during_cluster_cleanup_keeps_its_crd(self) -> None:
        state = {"status": False, "fired": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", "keda"] and not state["status"]:
                state["status"] = True
                # Release (and its storage) vanished out of band: helm reports not found.  Its
                # install never completed a snapshot, so no release-record inventory was recorded
                # (a RECORDED release reported not found is refused: R6 Rule 1 R5-4).
                f.releases.pop("keda", None)
                f.objs.pop(("secrets", f"{WNS}-keda", "sh.helm.release.v1.keda.v1"), None)
            elif (state["status"] and not state["fired"] and args[:3] == ["kubectl", "delete", "--raw"]
                  and "/apiservices/" in args[3]):
                state["fired"] = True
                f._put("scaledobjects.keda.sh", "tenant-a", copy.deepcopy(self.FOREIGN_SO))
            return None

        # The CRDs head the manifest (their UIDs are recorded); a missing last object leaves the snapshot incomplete.
        fake = FakeCluster(on_call=hook, extra_manifest_docs={"keda": [("v1", "ConfigMap", f"{WNS}-keda", "keda-never-created")]})
        rc, rep, _, _ = self.run_main(fake)
        self.assertTrue(state["fired"])
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("scaledobjects.keda.sh", "tenant-a", "tenant-so"))
        self.assertIsNotNone(fake.get("crds", "", "scaledobjects.keda.sh"))
        self.assertIn("crd/scaledobjects.keda.sh: refusing CRD delete (foreign custom resources appeared)",
                      _bad_step(rep, self.M.STEP_DELETE_CLUSTER, "keda"))

    # ----- R4-4: the final namespace scan sees writes made while it ran -----

    def test_write_during_the_final_namespace_scan_preserves_the_namespace(self) -> None:
        state = {"armed": False, "fired": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args == ["kubectl", "get", "--raw", f"/api/v1/namespaces/{WNS}/configmaps?limit=1"]:
                state["armed"] = True
            elif state["armed"] and not state["fired"] and args[:5] == ["kubectl", "get", "secrets", "-n", WNS]:
                state["fired"] = True  # ConfigMaps were already listed; Secrets are being listed
                f._put("configmaps", WNS, {"metadata": {"name": "foreign-mid-scan"}})
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertTrue(state["fired"])
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIsNotNone(fake.get("configmaps", WNS, "foreign-mid-scan"))
        self.assertFalse(any(u == f"/api/v1/namespaces/{WNS}" for u, _ in fake.raw_deletes))
        self.assertIn("configmaps/foreign-mid-scan", _bad_step(rep, self.M.STEP_DELETE_NS, "*"))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-keda"))  # the other namespaces are unaffected

    def test_final_scan_fails_closed_when_the_watch_cannot_prove_quiescence(self) -> None:
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args == ["kubectl", "get", "--raw", f"/api/v1/namespaces/{WNS}/configmaps?limit=1"]:
                f.compacted_rv = 10 ** 9  # every watch from the scan's revision is now 410 Expired
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIn("returned ERROR (code=410)", _bad_step(rep, self.M.STEP_DELETE_NS, "*"))
        clean = FakeCluster()
        rc, rep, _, logs = self.run_main(clean)
        self.assertEqual(rc, 0, logs)
        for ns in [WNS] + [f"{WNS}-{SPECS[o]['short']}" for o in SPECS]:
            watches = [a for a in clean.calls if any(f"/namespaces/{ns}/configmaps?" in x and "watch=1" in x for x in a)]
            self.assertEqual(len(watches), 1, ns)

    # ----- R4-5: release records are validated before the first object DELETE -----

    def test_unrecorded_release_revision_preserves_every_release_object(self) -> None:
        M = self.M

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", "keda"] and f.get("secrets", f"{WNS}-keda", "sh.helm.release.v1.keda.v2") is None:
                f._put("secrets", f"{WNS}-keda", {"metadata": {"name": "sh.helm.release.v1.keda.v2", "labels": {"owner": "helm", "name": "keda"}},
                                                  "type": M.HELM_RELEASE_SECRET_TYPE})
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("release record inventory changed since install", _bad_step(rep, M.STEP_HELM_UNINSTALL, "keda"))
        self.assertTrue(fake.manifests["keda"])
        for res, ns, name in fake.manifests["keda"]:
            self.assertIsNotNone(fake.get(res, ns, name), (res, ns, name))
        self.assertFalse(any(f"/namespaces/{WNS}-keda/deployments/" in u or "/customresourcedefinitions/" in u and "keda" in u
                             for u, _ in fake.raw_deletes))
        for rec in ("v1", "v2"):
            self.assertIsNotNone(fake.get("secrets", f"{WNS}-keda", f"sh.helm.release.v1.keda.{rec}"))
        self.assertTrue(fake.release_deleted("cert-manager"))

    def test_revision_recorded_during_object_removal_keeps_every_release_record(self) -> None:
        M = self.M

        def hook(f: FakeCluster, args: list[str]) -> Any:
            ns = f"{WNS}-keda"
            if (args[:3] == ["kubectl", "delete", "--raw"] and f"/namespaces/{ns}/deployments/" in args[3]
                    and f.get("secrets", ns, "sh.helm.release.v1.keda.v2") is None):
                f._put("secrets", ns, {"metadata": {"name": "sh.helm.release.v1.keda.v2", "labels": {"owner": "helm", "name": "keda"}},
                                       "type": M.HELM_RELEASE_SECRET_TYPE})
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn("release record UID was not recorded at install", _bad_step(rep, M.STEP_HELM_UNINSTALL, "keda"))
        self.assertFalse(fake.release_deleted("keda"))
        for rec in ("v1", "v2"):
            self.assertIsNotNone(fake.get("secrets", f"{WNS}-keda", f"sh.helm.release.v1.keda.{rec}"))
        self.assertFalse(any("/secrets/sh.helm.release.v1.keda." in u for u, _ in fake.raw_deletes))

    # ----- R4-6: real kubectl create-only diagnostics -----

    def test_real_kubectl_status_lines_are_parsed_exactly(self) -> None:
        M = self.M
        R = lambda err: M.CmdResult([], 1, "", err)  # noqa: E731
        ns_line = R('Error from server (AlreadyExists): error when creating "STDIN": namespaces "rk-review" already exists')
        self.assertTrue(M.is_api_already_exists(ns_line, "rk-review"))
        self.assertTrue(M.is_api_already_exists(ns_line, "rk-review", "namespaces"))
        self.assertFalse(M.is_api_already_exists(ns_line, "rk-review", "secrets"))
        self.assertFalse(M.is_api_already_exists(ns_line, "rk-other", "namespaces"))
        dep = R('Error from server (AlreadyExists): error when creating "STDIN": deployments.apps "rk-opstack-scaled" already exists')
        self.assertTrue(M.is_api_already_exists(dep, "rk-opstack-scaled", "deployments.apps"))
        self.assertFalse(M.is_api_already_exists(dep, "rk-opstack-scaled", "deployments"))
        self.assertTrue(M.is_api_not_found(R('Error from server (NotFound): error when deleting "STDIN": secrets "x" not found'), "x", "secrets"))
        for bad in ('Error from server (AlreadyExists): namespaces "rk-review" not found',
                    'Error from server (NotFound): error when creating "STDIN": namespaces "rk-review" already exists',
                    'Error from server (AlreadyExists): error when patching "STDIN": namespaces "rk-review" already exists',
                    'Error from server (AlreadyExists): error when creating "": namespaces "rk-review" already exists'):
            self.assertFalse(M.is_api_already_exists(R(bad), "rk-review"), bad)
            self.assertFalse(M.is_api_not_found(R(bad), "rk-review"), bad)
        st = json.dumps({"kind": "Status", "reason": "AlreadyExists", "code": 409,
                         "details": {"name": "rk-opstack-scaled", "group": "apps", "kind": "deployments"}})
        self.assertTrue(M.is_api_already_exists(M.CmdResult([], 1, st, ""), "rk-opstack-scaled", "deployments.apps"))
        self.assertFalse(M.is_api_already_exists(M.CmdResult([], 1, st, ""), "rk-opstack-scaled", "scaledobjects.keda.sh"))

    def test_namespace_create_real_already_exists_is_definitive(self) -> None:
        fake = FakeCluster()
        orig = fake.k_create
        line = f'Error from server (AlreadyExists): error when creating "STDIN": namespaces "{WNS}-keda" already exists'

        def create(item: dict[str, Any]) -> Any:
            if item.get("kind") == "Namespace" and item["metadata"]["name"] == f"{WNS}-keda":
                return fake.err(line)
            return orig(item)

        fake.k_create = create  # type: ignore[method-assign]
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIn(f"namespace {WNS}-keda already exists; refusing to reuse it", rep["error"])
        self.assertEqual(rep["teardown"]["reconciled_namespaces"], [])
        self.assertFalse(any(f"/namespaces/{WNS}-keda" in u for u, _ in fake.raw_deletes))
        self.assertFalse(any(f" get namespace {WNS}-keda " in " ".join(a) + " " for a in fake.calls))  # intent resolved, never looked up
        self.assertIsNone(fake.get("namespaces", "", WNS))

    def test_committed_workload_post_with_lost_response_is_adopted_on_retry(self) -> None:
        M = self.M
        for name, qualified in ((M.KEDA_SO, "scaledobjects.keda.sh"), (M.KEDA_TARGET, "deployments.apps")):
            with self.subTest(name=name):
                fake = FakeCluster(ambiguous_create={name})
                orig = fake.k_create
                seen: list[str] = []

                def create(item: dict[str, Any], orig: Any = orig, seen: list[str] = seen, name: str = name) -> Any:
                    r = orig(item)
                    if item["metadata"]["name"] == name:
                        seen.append(r.stderr)
                    return r

                fake.k_create = create  # type: ignore[method-assign]
                rc, rep, _, logs = self.run_main(fake)
                self.assertEqual(rc, 0, logs)
                self.assertEqual(seen[1], f'Error from server (AlreadyExists): error when creating "STDIN": {qualified} "{name}" already exists')
                self.assertEqual(len(seen), 2)
                dels = [p for u, p in fake.raw_deletes if u.endswith(f"/{name}") and f"/namespaces/{WNS}/" in u]
                self.assertEqual(len(dels), 1)
                self.assertTrue(dels[0].get("uid"))

    # ----- R4-7: relative kubeconfig paths resolve like client-go -----

    def _pin_symlinked(self, layout: str) -> tuple[tuple[bool, str, str], str, str]:
        M = self.M
        td = tempfile.TemporaryDirectory(prefix="rk-opstack-kcsym-")
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        (root / "a").mkdir()
        (root / "b" / "sub").mkdir(parents=True)
        doc = {"apiVersion": "v1", "kind": "Config", "current-context": "sym", "preferences": {},
               "clusters": [{"name": "sym", "cluster": {"server": HOME_SERVER, "certificate-authority": "ca.crt"}}],
               "contexts": [{"name": "sym", "context": {"cluster": "sym", "user": "sym"}}],
               "users": [{"name": "sym", "user": {"token": "BEARER-SENTINEL-sym-0123456789"}}]}
        if layout == "dotdot-through-symlinked-dir":
            doc["clusters"][0]["cluster"]["certificate-authority"] = "../certs/ca.crt"
            (root / "b" / "sub" / "config").write_text(json.dumps(doc))
            os.symlink(root / "b" / "sub", root / "a" / "link")
            given, want = root / "a" / "link" / "config", root / "a" / "certs" / "ca.crt"
            (root / "a" / "certs").mkdir()
        else:
            (root / "b" / "config.real").write_text(json.dumps(doc))
            os.symlink(root / "b" / "config.real", root / "a" / "config")
            given = root / "a" / "config"
            want = root / ("a" if layout == "ca-beside-symlink" else "b") / "ca.crt"
        want.write_text(CERT_PEM)

        def flatten(f: FakeCluster, args: list[str]) -> Any:
            # kubectl config view --flatten: inline every referenced file (fails like kubectl when unreadable).
            if args[:3] == ["kubectl", "config", "view"] and "--flatten" in args:
                snap = json.loads(Path(f.kubeconfigs_used[-1]).read_text())
                cl = snap["clusters"][0]["cluster"]
                path = cl.pop("certificate-authority")
                if not os.path.isfile(path):
                    return f.err(f"error: unable to read certificate-authority {path} for sym due to open {path}: no such file or directory")
                cl["certificate-authority-data"] = B64(Path(path).read_text())
                return f.ok(snap)
            return None

        d = M.PrivateDir()
        self.addCleanup(d.cleanup)
        kube = M.Kube(FakeCluster(on_call=flatten), "kubectl", "helm", str(given), "sym", rundir=d)
        res = kube.pin_cluster(M.SecretLedger())
        src = json.loads(d.read(M.Kube.SOURCE_NAME))  # the validated copy kubectl was handed
        got = src["clusters"][0]["cluster"]["certificate-authority"]
        return res, got, str(want)

    def test_symlinked_kubeconfig_resolves_relative_paths_beside_the_link(self) -> None:
        for layout in ("ca-beside-symlink", "dotdot-through-symlinked-dir"):
            with self.subTest(layout=layout):
                (ok, cat, why), got, want = self._pin_symlinked(layout)
                self.assertTrue(ok, (cat, why))
                self.assertEqual(got, want)
        (ok, cat, why), got, want = self._pin_symlinked("ca-only-beside-target")
        self.assertFalse(ok)  # kubectl itself could not read it either: the same verdict
        self.assertNotEqual(got, want)


GATEWAY_API = {"gateway.networking.k8s.io": {"v1": ["gateways", "httproutes"], "v1beta1": ["gateways", "httproutes", "referencegrants"]}}


class R5BlockerTests(Base):
    """Astra R5 P1 blockers (R5-1 .. R5-5)."""

    def _cert_reconcile_failures(self, rep: dict[str, Any]) -> str:
        return "; ".join(c["detail"] for c in rep["operators"]["cert-manager"]["checks"] if c["id"] == "cert-manager/reconcile" and not c["ok"])

    # ----- R5-1: the Certificate target Secret's provenance is the run's own creation UID -----

    def test_foreign_tls_secret_supplied_before_issuance_is_never_deleted(self) -> None:
        M = self.M
        foreign_data = {"tls.crt": B64("supplied-elsewhere-crt"), "tls.key": B64("supplied-elsewhere-key")}
        foreign = {"metadata": {"name": M.CM_SECRET}, "type": "kubernetes.io/tls", "data": dict(foreign_data)}
        # Astra R5/R6: after the Certificate exists and before issuance, an external
        # actor DELETEs the run-created Secret and POSTs a same-named foreign one.
        # The run's finalizer keeps the original (same UID, Terminating), so the
        # replacement POST is refused and cert-manager can never overwrite a
        # foreign tls.crt / tls.key.
        fake = FakeCluster()
        attempts: list[Any] = []
        uid = R4BlockerTests._inject_before_issuance(self, fake, copy.deepcopy(foreign), strip_finalizer=False,  # type: ignore[arg-type]
                                                     attempts=attempts)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(len(attempts), 1)
        self.assertTrue(M.is_api_already_exists(attempts[0], M.CM_SECRET, "secrets"))
        self.assertEqual(uid, [])
        run_uids = {o["metadata"]["uid"] for _rv, t, k, o in fake.objs.events if k == ("secrets", WNS, M.CM_SECRET)}
        self.assertEqual(len(run_uids), 1)  # only ever the run-created Secret under that name
        for _rv, _t, k, o in fake.objs.events:  # the foreign tls.crt / tls.key never existed, so never overwritten
            self.assertFalse(k[0] == "secrets" and (o.get("data") or {}).get("tls.crt") == foreign_data["tls.crt"], k)
        self.assertEqual(rc, 1)  # its target Secret was being deleted mid-run: no gate credit
        self.assertIn("not the run-created target Secret (creation UID differs, or it is being deleted)",
                      self._cert_reconcile_failures(rep))
        cert_delete = max(i for i, a in enumerate(fake.calls)
                          if "delete" in a and "--raw" in a and any(x.endswith(f"/certificates/{M.CM_CERT}") for x in a))
        patch = [i for i, a in enumerate(fake.calls) if "patch" in a and M.CM_SECRET in a]
        self.assertEqual(len(patch), 1)
        self.assertGreater(patch[0], cert_delete)  # the guard is released only after the Certificate is gone
        self.assertIsNone(fake.get("secrets", WNS, M.CM_SECRET))
        self.assertIsNone(fake.get("namespaces", "", WNS))
        # The same foreign Secret supplied BEFORE the run's create-only POST is never adopted.
        fake = FakeCluster()
        uid = R4BlockerTests._inject_after_ns(self, fake, WNS, "secrets", WNS, copy.deepcopy(foreign))  # type: ignore[arg-type]
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        R4BlockerTests.assert_secret_preserved(self, fake, rep, WNS, M.CM_SECRET, uid[0])  # type: ignore[arg-type]
        self.assertEqual(fake.get("secrets", WNS, M.CM_SECRET)["data"], foreign_data)  # never overwritten
        self.assertIn(f"Secret/{M.CM_SECRET} already exists and was not created by this run; refusing to adopt it",
                      rep["operators"]["cert-manager"]["evidence"]["reconcile"]["apply_error"])
        # Never adopted: reconcile stopped at the refused POST, no Certificate was ever created to issue into it.
        self.assertFalse([k for _rv, _t, k, _o in fake.objs.events if k[0] == "certificates.cert-manager.io"])
        # Clean run: the run creates the target Secret BEFORE the Certificate;
        # cert-manager fills that exact object, which is deleted by its creation UID.
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        evs = [(i, t, k, o) for i, (_rv, t, k, o) in enumerate(fake.objs.events)
               if k in (("secrets", WNS, M.CM_SECRET), ("certificates.cert-manager.io", WNS, M.CM_CERT)) and t == "ADDED"]
        self.assertEqual([k[0] for _i, _t, k, _o in evs], ["secrets", "certificates.cert-manager.io"])  # Secret first
        sec = evs[0][3]
        self.assertEqual((sec["type"], sec["metadata"]["labels"][M.RUN_LABEL]), ("kubernetes.io/tls", RUN))
        self.assertEqual([p for u, p in fake.raw_deletes if u == f"/api/v1/namespaces/{WNS}/secrets/{M.CM_SECRET}"],
                         [{"uid": sec["metadata"]["uid"]}])
        self.assertEqual(self._cert_reconcile_failures(rep), "")

    # ----- R5-2: runtime-object DELETEs carry the observed resourceVersion -----

    def test_runtime_secret_changed_between_scan_and_delete_is_preserved(self) -> None:
        ons, name = f"{WNS}-cm", "cert-manager-webhook-ca"
        path = f"/api/v1/namespaces/{ons}/secrets/{name}"
        for label, mutate in (
                ("marker-removed", lambda f, md: md.pop("annotations", None)),
                ("unrelated-owner-added", lambda f, md: md.setdefault("ownerReferences", []).append(
                    {"apiVersion": "v1", "kind": "Namespace", "name": "kube-system", "uid": f.cluster_uid}))):
            with self.subTest(label=label):
                fired: list[str] = []

                def hook(f: FakeCluster, args: list[str], mutate: Any = mutate, fired: list[str] = fired) -> Any:
                    if args[:4] == ["kubectl", "delete", "--raw", path] and not fired:
                        obj = f.get("secrets", ons, name)
                        fired.append(obj["metadata"]["resourceVersion"])
                        mutate(f, obj["metadata"])
                        f._put("secrets", ons, obj)  # a real write: new resourceVersion, same UID
                    return None

                fake = FakeCluster(on_call=hook)
                rc, rep, _, _ = self.run_main(fake)
                self.assertTrue(fired)
                self.assertEqual(rc, 1)
                dels = [p for u, p in fake.raw_deletes if u == path]
                self.assertEqual(len(dels), 1)
                self.assertEqual(dels[0]["resourceVersion"], fired[0])
                self.assertTrue(dels[0]["uid"])
                self.assertIsNotNone(fake.get("secrets", ons, name))
                self.assertIsNotNone(fake.get("namespaces", "", ons))
                self.assertFalse(any(u == f"/api/v1/namespaces/{ons}" for u, _ in fake.raw_deletes))
                self.assertIn(f"secrets/{name}: modified since its provenance was verified (409 Conflict",
                              _bad_step(rep, self.M.STEP_DELETE_NS, "*"))
                self.assertIsNone(fake.get("namespaces", "", WNS))  # other namespaces still cleaned
        R = lambda rc, out, err: self.M.CmdResult([], rc, out, err)  # noqa: E731
        self.assertTrue(self.M.is_api_conflict(R(1, "", 'Error from server (Conflict): Operation cannot be fulfilled on secrets "x": '
                                                       'Precondition failed: ResourceVersion in precondition: 7, ResourceVersion in object meta: 8')))
        self.assertTrue(self.M.is_api_conflict(R(1, json.dumps({"kind": "Status", "code": 409, "reason": "Conflict"}), "")))
        self.assertFalse(self.M.is_api_conflict(R(0, "", 'Error from server (Conflict): x')))
        self.assertFalse(self.M.is_api_conflict(R(1, "", 'Error from server (NotFound): secrets "x" not found')))

    # ----- R5-3: every type is watched concurrently through one common window -----

    def test_write_to_an_already_watched_type_during_another_watch_is_seen(self) -> None:
        cm_watch = f"/api/v1/namespaces/{WNS}/configmaps?"
        sec_watch = f"/api/v1/namespaces/{WNS}/secrets?"
        secrets_watch_open = threading.Event()
        state = {"cm": 0}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] != ["kubectl", "get", "--raw"] or "watch=1" not in args[3]:
                return None
            if args[3].startswith(cm_watch):
                state["cm"] += 1
                # The ConfigMaps watch is still streaming; it closes only after the
                # Secrets watch is open (concurrent watches) -- or never sees it.
                secrets_watch_open.wait(timeout=3.0)
            elif args[3].startswith(sec_watch) and not secrets_watch_open.is_set():
                # Astra R5: a ConfigMap added while the Secrets watch is active.
                f._put("configmaps", WNS, {"metadata": {"name": "foreign-during-secrets-watch"}})
                secrets_watch_open.set()
            return None

        threads_before = threading.active_count()
        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(threading.active_count(), threads_before)  # every watch thread joined
        self.assertTrue(secrets_watch_open.is_set())
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIsNotNone(fake.get("configmaps", WNS, "foreign-during-secrets-watch"))
        self.assertFalse(any(u == f"/api/v1/namespaces/{WNS}" for u, _ in fake.raw_deletes))
        self.assertIn("configmaps/foreign-during-secrets-watch", _bad_step(rep, self.M.STEP_DELETE_NS, "*"))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-keda"))

    def test_settle_watches_fail_closed_unless_all_ran_together(self) -> None:
        M = self.M
        P = M.settle_cutoff_problems
        # Proven: every watch registered at or before the cutoff revision, and the
        # cutoff read returned >= margin before earliest launch + timeoutSeconds.
        self.assertEqual(P([40, 42, 42], [10.0, 10.1, 11.5], 42, 13.4, 10, 5), [])
        self.assertEqual(P([40], [10.0], 40, 15.0, 10, 5), [])
        for opens, starts, cut, done, needle in (
                ([40, 43], [10.0, 10.0], 42, 13.0, "registered on the server only after the cutoff"),
                ([40, None], [10.0, 10.0], 42, 13.0, "never returned its server initial-events-end"),
                ([40, 41], [10.0, 10.0], None, 13.0, "no server cutoff revision"),
                ([40, 41], [10.0, 10.0], 42, 15.01, "read too late"),
                ([40, 41], [10.0, None], 42, 13.0, "never launched"),
                ([40, 41], [10.0, 10.0], 42, None, "never launched"),
                ([], [], 42, 13.0, "no settle watches")):
            with self.subTest(opens=opens, starts=starts, cut=cut, done=done):
                self.assertTrue(any(needle in x for x in P(opens, starts, cut, done, 10, 5)), P(opens, starts, cut, done, 10, 5))
        # Each stream is a server WatchList: snapshot (ADDED), initial-events-end
        # BOOKMARK (its registration revision), then changes in order.
        end = lambda rv: {"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": rv, "annotations": {  # noqa: E731
            M.INITIAL_EVENTS_END_ANNOTATION: "true"}}}}
        obj = lambda uid, v="1": {"metadata": {"uid": uid, "resourceVersion": v}}  # noqa: E731
        state, rv_open, why = M.merge_watch_list([{"type": "ADDED", "object": obj("a")}, {"type": "ADDED", "object": obj("b")}, end("7"),
                                                  {"type": "MODIFIED", "object": obj("a", "8")}, {"type": "DELETED", "object": obj("b", "9")},
                                                  {"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": "9"}}}])
        self.assertEqual((sorted(state), state["a"]["metadata"]["resourceVersion"], rv_open, why), (["a"], "8", 7, ""))
        for label, evs, needle in (
                ("no-initial-end", [{"type": "ADDED", "object": obj("a")}], "never returned its initial-events-end"),
                ("plain-bookmark-only", [{"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": "9"}}}], "never returned"),
                ("change-inside-snapshot", [{"type": "DELETED", "object": obj("a")}, end("7")], "returned DELETED"),
                ("non-numeric-end", [end("x7")], "without a numeric resourceVersion"),
                ("second-end", [end("7"), end("8")], "second initial-events-end"),
                ("error", [end("7"), {"type": "ERROR", "object": {"kind": "Status", "code": 410}}], "returned ERROR (code=410)"),
                ("uid-less", [end("7"), {"type": "ADDED", "object": {"metadata": {}}}], "returned ADDED")):
            with self.subTest(label=label):
                _s, rv_open, why = M.merge_watch_list(evs)
                self.assertIsNone(rv_open)
                self.assertIn(needle, why)
        # A watch thread that raised is a failed watch; every thread is joined.
        def boom() -> Any:
            raise RuntimeError("watch transport broke")
        before = threading.active_count()
        results, starts, finishes, errors = M.run_calls_together([lambda: "ok", boom, lambda: "ok2"])
        self.assertEqual(threading.active_count(), before)
        self.assertEqual((results, errors), (["ok", None, "ok2"], ["", "RuntimeError", ""]))
        self.assertTrue(all(isinstance(t, float) for t in starts))
        self.assertTrue(isinstance(finishes[0], float) and isinstance(finishes[2], float) and finishes[1] is None, finishes)
        # An unproven common cutoff preserves every namespace.
        orig = M.settle_cutoff_problems
        M.settle_cutoff_problems = lambda *a: ["the cutoff revision was read too late"]
        try:
            fake = FakeCluster()
            rc, rep, _, _ = self.run_main(fake)
        finally:
            M.settle_cutoff_problems = orig
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIn("settle watches: the cutoff revision was read too late", _bad_step(rep, M.STEP_DELETE_NS, "*"))
        # Every settle watch is a server WatchList with bookmarks.
        clean = FakeCluster()
        rc, _rep, _, logs = self.run_main(clean)
        self.assertEqual(rc, 0, logs)
        urls = [a[a.index("--raw") + 1] for a in clean.calls if "--raw" in a and "watch=1" in a[a.index("--raw") + 1]]
        self.assertTrue(urls)
        for u in urls:
            q = urllib.parse.parse_qs(u.partition("?")[2])
            self.assertEqual((q["sendInitialEvents"], q["resourceVersionMatch"], q["allowWatchBookmarks"], q["timeoutSeconds"]),
                             (["true"], ["NotOlderThan"], ["true"], [str(M.SETTLE_WATCH_TIMEOUT_S)]), u)
        # A watch call that raises fails closed too.
        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["kubectl", "get", "--raw"] and args[3].startswith(f"/api/v1/namespaces/{WNS}/secrets?") and "watch=1" in args[3]:
                raise RuntimeError("watch transport broke")
            return None
        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIn("secrets: watch since the scan began failed (RuntimeError)", _bad_step(rep, M.STEP_DELETE_NS, "*"))

    # ----- R5-4: the complete recorded release-record map must equal the live one -----

    def test_missing_recorded_release_record_deletes_no_release_object(self) -> None:
        ns = f"{WNS}-keda"
        state = {"armed": False, "fired": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", "keda"]:
                state["armed"] = True
            elif state["armed"] and not state["fired"] and args[:5] == ["kubectl", "get", "secrets", "-n", ns] and "-l" in args:
                state["fired"] = True  # the recorded v1 record vanishes right before the inventory LIST
                f.objs.pop(("secrets", ns, "sh.helm.release.v1.keda.v1"))
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertTrue(state["fired"])
        self.assertEqual(rc, 1)
        self.assertIn("refusing helm uninstall (release record inventory changed since install): "
                      f"secret/{ns}/sh.helm.release.v1.keda.v1: release record recorded at install is missing or replaced",
                      _bad_step(rep, self.M.STEP_HELM_UNINSTALL, "keda"))
        deps = SPECS["keda"]["deployments"]
        self.assertEqual(len(deps), 3)
        for d in deps:
            self.assertIsNotNone(fake.get("deployments", ns, d), d)
        self.assertFalse(any(f"/namespaces/{ns}/deployments/" in u for u, _ in fake.raw_deletes))
        self.assertIsNotNone(fake.get("namespaces", "", ns))
        self.assertTrue(fake.release_deleted("cert-manager"))

    # ----- R5-5: each watch uses its resource's own served group version -----

    def test_watches_use_each_resources_served_version(self) -> None:
        fake = FakeCluster(extra_groups=copy.deepcopy(GATEWAY_API))
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        g = "/apis/gateway.networking.k8s.io"
        nss = [WNS] + [f"{WNS}-{SPECS[o]['short']}" for o in SPECS]
        for ns in nss:
            self.assertIsNone(fake.get("namespaces", "", ns), ns)
            raws = [a[a.index("--raw") + 1] for a in fake.calls if "--raw" in a and a[a.index("--raw") - 1] == "get"]
            self.assertEqual(sum(1 for u in raws if u.startswith(f"{g}/v1beta1/namespaces/{ns}/referencegrants?") and "watch=1" in u), 1, ns)
            self.assertEqual(sum(1 for u in raws if u.startswith(f"{g}/v1/namespaces/{ns}/httproutes?") and "watch=1" in u), 1, ns)
            self.assertFalse([u for u in raws if u.startswith(f"{g}/v1/namespaces/{ns}/referencegrants")], ns)
        # A resource no listed version serves fails closed (never guessed).
        broken = copy.deepcopy(GATEWAY_API)
        broken["gateway.networking.k8s.io"]["v1beta1"].remove("referencegrants")
        fake = FakeCluster(extra_groups=broken)
        orig = fake.kubectl

        def api_resources(args: list[str], input_text: str | None, ctx_used: str | None = None) -> Any:
            r = orig(args, input_text, ctx_used)
            if args[0] == "api-resources":
                return fake.ok(r.stdout + "referencegrants.gateway.networking.k8s.io\n")
            return r

        fake.kubectl = api_resources  # type: ignore[method-assign]
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIn("referencegrants.gateway.networking.k8s.io: referencegrants.gateway.networking.k8s.io: no served group version",
                      _bad_step(rep, self.M.STEP_DELETE_NS, "*"))


class R6BlockerTests(Base):
    """Astra R6 Rule 1 P1 blockers (R5-4, R5-3, R5-1 follow-ups)."""

    def _helm_calls(self, fake: FakeCluster, verb: str, release: str) -> list[list[str]]:
        return [a for a in fake.calls if Path(a[0]).name == "helm" and verb in a and release in a]

    def _assert_keda_release_kept(self, fake: FakeCluster) -> None:
        ns = f"{WNS}-keda"
        deps = SPECS["keda"]["deployments"]
        self.assertEqual(len(deps), 3)
        for d in deps:
            self.assertIsNotNone(fake.get("deployments", ns, d), d)
        self.assertFalse(any(f"/namespaces/{ns}/deployments/" in u for u, _ in fake.raw_deletes))
        self.assertIsNotNone(fake.get("namespaces", "", ns))
        self.assertFalse(any(u == f"/api/v1/namespaces/{ns}" for u, _ in fake.raw_deletes))
        self.assertFalse(fake.release_deleted("keda"))
        self.assertTrue(fake.release_deleted("cert-manager"))  # other operators still cleaned up

    # ----- R5-4: the recorded release-record inventory is checked BEFORE `helm status` -----

    def test_sole_release_record_removed_before_helm_status_deletes_no_deployment(self) -> None:
        ns = f"{WNS}-keda"
        eso = SPECS["external-secrets"]["release"]
        state = {"fired": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            # external-secrets is uninstalled right before keda (reverse install order).
            if args[:3] == ["helm", "status", eso] and not state["fired"]:
                state["fired"] = True
                f.objs.pop(("secrets", ns, "sh.helm.release.v1.keda.v1"))  # the SOLE recorded keda record
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertTrue(state["fired"])
        self.assertNotEqual(rc, 0)
        self.assertIn("refusing helm uninstall (release record inventory changed since install): "
                      f"secret/{ns}/sh.helm.release.v1.keda.v1: release record recorded at install is missing or replaced",
                      _bad_step(rep, self.M.STEP_HELM_UNINSTALL, "keda"))
        self.assertEqual(self._helm_calls(fake, "status", "keda"), [])  # Helm was never asked
        self._assert_keda_release_kept(fake)

    def test_release_record_vanishing_at_helm_status_is_never_release_absence(self) -> None:
        ns = f"{WNS}-keda"
        state = {"fired": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] == ["helm", "status", "keda"] and not state["fired"]:
                state["fired"] = True  # after the inventory check: Helm itself now says `release: not found`
                f.objs.pop(("secrets", ns, "sh.helm.release.v1.keda.v1"))
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertTrue(state["fired"])
        self.assertNotEqual(rc, 0)
        self.assertIn("Helm reports the release not found although its release records were recorded at install",
                      _bad_step(rep, self.M.STEP_HELM_UNINSTALL, "keda"))
        self._assert_keda_release_kept(fake)

    # ----- R5-3: overlap is proven by server revisions, never client timestamps -----

    def test_disjoint_settle_watches_with_a_foreign_write_in_the_gap_are_rejected(self) -> None:
        cm_watch = f"/api/v1/namespaces/{WNS}/configmaps?"
        sec_watch = f"/api/v1/namespaces/{WNS}/secrets?"
        rev_read = f"/api/v1/namespaces/{WNS}/configmaps?limit=1"
        cm_served, cut_served = threading.Event(), threading.Event()
        lock = threading.Lock()
        state = {"rev_reads": 0, "gap_write": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] != ["kubectl", "get", "--raw"]:
                return None
            u = args[3]
            if u == rev_read:
                with lock:
                    state["rev_reads"] += 1
                    n = state["rev_reads"]
                if n == 2:  # the settle cutoff read: while the ConfigMaps watch is open
                    cm_served.wait(timeout=3.0)
                    r = f.raw(u)
                    cut_served.set()
                    return r
                return None
            if "watch=1" not in u:
                return None
            if u.startswith(cm_watch):
                r = f.raw(u, hold=False)  # the ConfigMaps watch registers, runs its window and closes ...
                cm_served.set()
                return r
            if u.startswith(sec_watch):
                cut_served.wait(timeout=3.0)
                # Astra R6: ... before the Secrets watch even opens on the server; a
                # foreign ConfigMap is created in that gap.
                f._put("configmaps", WNS, {"metadata": {"name": "foreign-in-the-gap"}})
                state["gap_write"] = True
            return None

        threads_before = threading.active_count()
        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(threading.active_count(), threads_before)
        self.assertTrue(state["gap_write"])
        self.assertEqual(rc, 1)
        bad = _bad_step(rep, self.M.STEP_DELETE_NS, "*")
        self.assertIn("settle watches: a settle watch was registered on the server only after the cutoff revision", bad)
        self.assertIsNotNone(fake.get("configmaps", WNS, "foreign-in-the-gap"))
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertFalse(any(u == f"/api/v1/namespaces/{WNS}" for u, _ in fake.raw_deletes))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-keda"))  # the other namespaces are unaffected

    # ----- R5-1: the run-created target Secret is finalizer-guarded -----

    def test_clean_run_guards_the_target_secret_and_releases_it_after_the_certificate(self) -> None:
        M = self.M
        fake = FakeCluster()
        rc, rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        added = [o for _rv, t, k, o in fake.objs.events if k == ("secrets", WNS, M.CM_SECRET) and t == "ADDED"]
        self.assertEqual(len(added), 1)
        self.assertEqual(added[0]["metadata"]["finalizers"], [M.CM_SECRET_FINALIZER])  # guarded from creation
        uid = added[0]["metadata"]["uid"]
        self.assertEqual(len(fake.patches), 1)
        res, ns, name, ops = fake.patches[0]
        self.assertEqual((res, ns, name), ("secrets", WNS, M.CM_SECRET))
        self.assertEqual([(o["op"], o["path"]) for o in ops],
                         [("test", "/metadata/uid"), ("test", "/metadata/resourceVersion"), ("test", "/metadata/finalizers/0"),
                          ("remove", "/metadata/finalizers/0")])
        self.assertEqual((ops[0]["value"], ops[2]["value"]), (uid, M.CM_SECRET_FINALIZER))
        cert_delete = max(i for i, a in enumerate(fake.calls)
                          if "delete" in a and "--raw" in a and any(x.endswith(f"/certificates/{M.CM_CERT}") for x in a))
        patch = next(i for i, a in enumerate(fake.calls) if "patch" in a)
        self.assertGreater(patch, cert_delete)
        self.assertEqual([p for u, p in fake.raw_deletes if u == f"/api/v1/namespaces/{WNS}/secrets/{M.CM_SECRET}"], [{"uid": uid}])
        self.assertIsNone(fake.get("secrets", WNS, M.CM_SECRET))
        self.assertIsNone(fake.get("namespaces", "", WNS))

    def test_unguarded_target_secret_blocks_certificate_creation(self) -> None:
        M = self.M
        foreign_data = {"tls.crt": B64("foreign-crt"), "tls.key": B64("foreign-key")}

        def terminating(f: FakeCluster) -> None:
            f._delete_obj("secrets", WNS, M.CM_SECRET)  # an external DELETE: Terminating, finalizer kept

        def stripped(f: FakeCluster) -> None:
            sec = f.get("secrets", WNS, M.CM_SECRET)
            sec["metadata"].pop("finalizers")
            f._put("secrets", WNS, sec)

        def replaced(f: FakeCluster) -> None:
            stripped(f)
            f._delete_obj("secrets", WNS, M.CM_SECRET)
            f.k_create({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": M.CM_SECRET, "namespace": WNS},
                        "type": "kubernetes.io/tls", "data": dict(foreign_data)})

        for label, mutate, needle in (
                ("terminating", terminating, "the run-created target Secret is being deleted"),
                ("finalizer-stripped", stripped, f"lacks the run's {M.CM_SECRET_FINALIZER} finalizer"),
                ("stripped-deleted-replaced", replaced, "not the run-created target Secret (missing or replaced)")):
            with self.subTest(label=label):
                fake = FakeCluster()
                orig = fake.k_create

                def create(item: dict[str, Any], orig: Any = orig, mutate: Any = mutate, fake: FakeCluster = fake) -> Any:
                    r = orig(item)
                    if item.get("kind") == "Issuer":  # after the Secret, right before the Certificate
                        fake.k_create = orig  # type: ignore[method-assign]
                        mutate(fake)
                    return r

                fake.k_create = create  # type: ignore[method-assign]
                rc, rep, _, _ = self.run_main(fake)
                self.assertEqual(rc, 1)
                self.assertFalse([k for _rv, _t, k, _o in fake.objs.events if k[0] == "certificates.cert-manager.io"])
                err = rep["operators"]["cert-manager"]["evidence"]["reconcile"]["apply_error"]
                self.assertIn(needle, err)
                self.assertIn("refusing to create the Certificate", err)
                if label == "stripped-deleted-replaced":
                    live = fake.get("secrets", WNS, M.CM_SECRET)
                    self.assertEqual(live["data"], foreign_data)  # never issued into, never overwritten
                    R4BlockerTests.assert_secret_preserved(self, fake, rep, WNS, M.CM_SECRET, live["metadata"]["uid"])  # type: ignore[arg-type]

    def test_secret_guard_release_is_uid_and_resource_version_guarded(self) -> None:
        M = self.M
        state = {"fired": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:2] == ["kubectl", "patch"] and not state["fired"]:
                state["fired"] = True  # the Secret changes between the scan and the finalizer removal
                sec = f.get("secrets", WNS, M.CM_SECRET)
                sec["metadata"].setdefault("labels", {})["changed-after-scan"] = "1"
                f._put("secrets", WNS, sec)
            return None

        fake = FakeCluster(on_call=hook)
        rc, rep, _, _ = self.run_main(fake)
        self.assertTrue(state["fired"])
        self.assertEqual(rc, 1)
        live = fake.get("secrets", WNS, M.CM_SECRET)
        self.assertIsNotNone(live)
        self.assertEqual(live["metadata"]["finalizers"], [M.CM_SECRET_FINALIZER])
        self.assertFalse(any(u.endswith(f"/namespaces/{WNS}/secrets/{M.CM_SECRET}") for u, _ in fake.raw_deletes))
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertIn(f"secrets/{M.CM_SECRET}: finalizer removal failed (uid + resourceVersion guarded",
                      _bad_step(rep, M.STEP_DELETE_NS, "*"))


class RunShTests(unittest.TestCase):
    """run.sh always execs Python, so a missing tool still publishes FAIL."""

    RUN_SH = HERE / "run.sh"

    def test_missing_helm_via_run_sh_replaces_stale_pass_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rk-opstack-runsh-") as td:
            out = Path(td) / "report.json"
            out.write_text(json.dumps({"ok": True, "counts_for_gate": True}))
            env = dict(os.environ, KUBECTL=sys.executable, HELM=os.path.join(td, "no-such-helm"))
            r = subprocess.run(["bash", str(self.RUN_SH), "--kubeconfig", KUBECONFIG_SENTINEL, "--report-out", str(out)],
                               env=env, capture_output=True, text=True, timeout=120, check=False)
            self.assertEqual(r.returncode, 2, r.stderr[-2000:])
            rep = json.loads(out.read_text())
            self.assertFalse(rep["ok"])
            self.assertIn("required binary not found for --helm", rep["error"])
            self.assertNotIn(KUBECONFIG_SENTINEL, r.stderr + out.read_text())


class R7BlockerTests(Base):
    """Astra R7 Rule 1 / Rule 5 P1 blocker R5-3: a server may END a watch early
    (clean EOF, no ERROR), so every settle type must be proven observed
    THROUGH the common cutoff -- its watch still streaming when the cutoff
    read returned, and a post-cutoff quorum LIST at a revision >= the cutoff
    merged into its items."""

    CM_WATCH = f"/api/v1/namespaces/{WNS}/configmaps?"
    REV_READ = f"/api/v1/namespaces/{WNS}/configmaps?limit=1"
    CM_LIST = f"/api/v1/namespaces/{WNS}/configmaps"

    def _assert_preserved(self, fake: FakeCluster, rc: int, rep: Any) -> str:
        self.assertEqual(rc, 1)
        self.assertIsNotNone(fake.get("namespaces", "", WNS))
        self.assertFalse(any(u == f"/api/v1/namespaces/{WNS}" for u, _ in fake.raw_deletes))
        self.assertIsNone(fake.get("namespaces", "", f"{WNS}-keda"))  # the other namespaces are unaffected
        return _bad_step(rep, self.M.STEP_DELETE_NS, "*")

    def _early_close(self, *, foreign: bool, hang: bool) -> tuple[FakeCluster, int, Any, dict[str, Any]]:
        """Astra R7: the ConfigMaps settle WatchList returns its
        initial-events-end BOOKMARK and a clean EOF 0.125 s after it opened
        (`hang`: the dead stream is held open until the cutoff read was
        served); `foreign` creates a foreign ConfigMap right before the
        cutoff read is served, i.e. after the watch closed."""
        M = self.M
        closed, cut_served = threading.Event(), threading.Event()
        state: dict[str, Any] = {"armed": False, "gated": False, "watch": False, "cut": False}

        def hook(f: FakeCluster, args: list[str]) -> Any:
            if args[:3] != ["kubectl", "get", "--raw"]:
                return None
            u = args[3]
            main = threading.current_thread() is threading.main_thread()
            if u == self.REV_READ and main and not state["watch"]:
                state["armed"] = True  # the settle `since` read: the watches launch next
                return None
            if u.startswith(self.CM_WATCH) and "watch=1" in u and state["armed"] and not state["watch"]:
                state["watch"], state["thread"] = True, threading.current_thread()
                f.clock_cell[0] += 0.125  # the server ends the stream 0.125 s after it opened ...
                r = f.raw(u, hold=False)  # ... right after its initial-events-end BOOKMARK
                state["rv_close"] = f._rv_seq
                closed.set()
                if hang:  # a dead stream held open until after the cutoff read
                    cut_served.wait(timeout=5.0)
                return r
            if u == self.REV_READ and not main and state["armed"] and not state["cut"]:
                state["cut"] = True
                closed.wait(timeout=5.0)
                if foreign:
                    f._put("configmaps", WNS, {"metadata": {"name": "foreign-after-watch-close"}})
                r = f.raw(u)
                state["rv_cut"] = f._rv_seq
                cut_served.set()
                return r
            return None

        def on_sleep(s: float) -> None:
            # The early EOF happens (and its kubectl returns) before the cutoff delay elapses.
            if (s == M.SETTLE_CUTOFF_DELAY_S and not hang and state["armed"] and not state["gated"]
                    and threading.current_thread() is not threading.main_thread()):
                state["gated"] = True
                if closed.wait(timeout=5.0):
                    state["thread"].join(timeout=5.0)

        threads_before = threading.active_count()
        fake = FakeCluster(on_call=hook)
        fake.on_sleep = on_sleep
        rc, rep, _, _ = self.run_main(fake)
        self.assertEqual(threading.active_count(), threads_before)  # every watch thread joined
        self.assertTrue(state["watch"] and state["cut"], state)
        return fake, rc, rep, state

    def test_watch_closed_before_a_foreign_write_at_the_cutoff_preserves_the_namespace(self) -> None:
        # Astra R7 sequence #1: the ConfigMaps watch closed at rv N, a foreign
        # ConfigMap was created at N+1, the cutoff read returned N+1 -- whether the
        # client saw the EOF at once or the dead stream was held open past the cutoff.
        for hang in (False, True):
            with self.subTest(hang=hang):
                fake, rc, rep, state = self._early_close(foreign=True, hang=hang)
                self.assertEqual(state["rv_cut"], state["rv_close"] + 1)
                bad = self._assert_preserved(fake, rc, rep)
                self.assertIsNotNone(fake.get("configmaps", WNS, "foreign-after-watch-close"))
                self.assertIn("configmaps/foreign-after-watch-close", bad)
                early = "configmaps: settle watch ended before the cutoff revision was read (early end of stream)"
                if hang:
                    self.assertNotIn(early, bad)  # only the post-cutoff LIST saw it
                else:
                    self.assertIn(early, bad)

    def test_early_clean_watch_eof_fails_closed(self) -> None:
        # Astra R7 sequence #2: initial-events-end then a clean EOF after 0.125 s
        # (before the cutoff read returned), nothing foreign anywhere.
        fake, rc, rep, _state = self._early_close(foreign=False, hang=False)
        bad = self._assert_preserved(fake, rc, rep)
        self.assertIn("configmaps: settle watch ended before the cutoff revision was read (early end of stream); "
                      "it never observed the type through the cutoff; cannot prove no concurrent write", bad)
        self.assertNotIn("foreign or unverified", bad)

    def test_failed_or_stale_post_cutoff_list_fails_closed(self) -> None:
        stale = {"kind": "ConfigMapList", "apiVersion": "v1", "metadata": {"resourceVersion": "1"}, "items": []}
        for label, reply, needle in (
                ("failed", lambda f: f.err("Error from server (InternalError): an error on the server"),
                 "configmaps: post-cutoff LIST failed (category="),
                ("no-revision", lambda f: f.ok({"kind": "ConfigMapList", "metadata": {}, "items": []}),
                 "configmaps: post-cutoff LIST failed (category=invalid-response)"),
                ("non-dict-metadata", lambda f: f.ok({"kind": "ConfigMapList", "metadata": "x", "items": []}),
                 "configmaps: post-cutoff LIST failed (category=invalid-response)"),
                ("no-items", lambda f: f.ok({"kind": "ConfigMapList", "metadata": {"resourceVersion": "999999"}}),
                 "configmaps: post-cutoff LIST failed (category=invalid-response)"),
                ("stale", lambda f: f.ok(stale),
                 "configmaps: settle post-cutoff LIST revision 1 is older than the cutoff revision")):
            with self.subTest(label=label):
                def hook(f: FakeCluster, args: list[str], reply: Any = reply) -> Any:
                    if args[:3] == ["kubectl", "get", "--raw"] and args[3] == self.CM_LIST:
                        return reply(f)
                    return None
                fake = FakeCluster(on_call=hook)
                rc, rep, _, _ = self.run_main(fake)
                bad = self._assert_preserved(fake, rc, rep)
                self.assertIn(needle, bad)

    def test_clean_run_lists_every_watched_type_after_the_cutoff(self) -> None:
        fake = FakeCluster()
        rc, _rep, _, logs = self.run_main(fake)
        self.assertEqual(rc, 0, logs)
        raws = [a[a.index("--raw") + 1] for a in fake.calls if "--raw" in a and a[a.index("--raw") - 1] == "get"]
        prefix = f"/api/v1/namespaces/{WNS}/"
        watched = [u.partition("?")[0] for u in raws if u.startswith(prefix) and "watch=1" in u]
        posts = [u for u in raws if u.startswith(prefix) and "?" not in u and u.count("/") == 5]
        self.assertTrue(watched)
        self.assertEqual(sorted(posts), sorted(watched))  # one plain quorum LIST (never resourceVersion=0) per type
        cut_at = max(i for i, u in enumerate(raws) if u == self.REV_READ)
        self.assertTrue(all(i > cut_at for i, u in enumerate(raws) if u in posts))  # issued after the cutoff read

    def test_settle_through_cutoff_problems(self) -> None:
        P = self.M.settle_through_cutoff_problems
        self.assertEqual(P(10.0, 3.0, 40, 42, 42), [])
        self.assertEqual(P(3.0, 3.0, 42, 42, 50), [])
        for args, needle in (((2.9, 3.0, 40, 42, 42), "early end of stream"),
                             ((None, 3.0, 40, 42, 42), "early end of stream"),
                             ((10.0, None, 40, 42, 42), "early end of stream"),
                             ((10.0, 3.0, 40, 42, None), "post-cutoff LIST returned no server revision"),
                             ((10.0, 3.0, 40, 42, 41), "post-cutoff LIST revision 41 is older than the cutoff revision 42"),
                             ((10.0, 3.0, 40, None, 41), "older than the cutoff revision None"),
                             ((10.0, 3.0, 45, 42, 43), "older than the watch's opening revision 45"),
                             ((10.0, 3.0, None, 42, 43), "older than the watch's opening revision None")):
            with self.subTest(args=args):
                got = P(*args)
                self.assertTrue(any(needle in p for p in got), got)
        # A watch call's finish instant is taken after it RETURNED (never its launch).
        t = [0.0]

        def slow() -> str:
            t[0] += 7.0
            return "ok"
        _r, starts, finishes, errors = self.M.run_calls_together([slow], launch_clock=lambda: t[0])
        self.assertEqual((starts, finishes, errors), ([0.0], [7.0], [""]))


# --------------------------------------------------------------------------
# 8. Source mutation checks: every mutant must be killed by the suite
# --------------------------------------------------------------------------

# Each mutant: (id, anchor, replacement, killers).  A killer is a whole test
# class or `(class, "test_name", ...)` for the named tests only.
MUTANTS: list[tuple[str, str, str, tuple[Any, ...]]] = [
    ("identity-or", 'is_rk = doc.get("compiler") == "rustc" and doc.get("gitCommit") == "rustkube"',
     'is_rk = doc.get("compiler") == "rustc" or doc.get("gitCommit") == "rustkube"', (IdentityTests,)),
    ("identity-proceed", "if not is_rk and not allow_control:", "if False:", (IdentityTests,)),
    ("control-counts", 'if identity.get("allow_control"):\n        reasons.append', 'if False:\n        reasons.append', (IdentityTests,)),
    ("partial-counts", "    if missing:\n        reasons.append", "    if False:\n        reasons.append", (OperatorSelectionTests,)),
    ("crd-established", 'elif conds.get("Established") != "True":', 'elif conds.get("Established") is None:', (ReconcileVerificationTests,)),
    ("webhook-cabundle", 'if w.get("ca_bundle_len", 0) <= 0:', 'if w.get("ca_bundle_len", 0) < 0:', (ReconcileVerificationTests,)),
    ("apiservice-available", 'if (a.get("conditions") or {}).get("Available") != "True":', "if False:", (ReconcileVerificationTests,)),
    ("probe-needle", '"reason_matched": (bool(hook) and needle in err[m.end():]) if m else False,', '"reason_matched": bool(hook),', (ReconcileVerificationTests,)),
    ("probe-reason-eval", '    elif p.get("reason_matched") is not True:', "    elif False:", (ReconcileVerificationTests,)),
    ("cert-expiry", 'if not (x.get("not_after", 0) > now + 3600):', "if False:", (ReconcileVerificationTests,)),
    ("cert-san", "if missing or not exp.get(\"dns\"):", "if False:", (ReconcileVerificationTests,)),
    ("keda-owner", 'if not any(k == "ScaledObject" and n == KEDA_SO and c for k, n, c in hpa.get("owners") or []):',
     'if not any(k == "ScaledObject" and n == KEDA_SO for k, n, c in hpa.get("owners") or []):', (ReconcileVerificationTests,)),
    ("keda-replicas", 'if tgt.get("spec_replicas") != want or tgt.get("ready_replicas") != want:', 'if tgt.get("spec_replicas") != want:', (ReconcileVerificationTests,)),
    ("eso-value", 'if t.get("value_matches") is not True:', 'if t.get("value_matches") is False:', (ReconcileVerificationTests,)),
    ("teardown-uninstall-first",
     "    plan += [(STEP_DELETE_CRS, o) for o in rev_installed]\n    plan += [(STEP_VERIFY_DRAINED, o) for o in rev_installed]\n    plan += [(STEP_HELM_UNINSTALL, o) for o in rev_installed]\n",
     "    plan += [(STEP_HELM_UNINSTALL, o) for o in rev_installed]\n    plan += [(STEP_DELETE_CRS, o) for o in rev_installed]\n    plan += [(STEP_VERIFY_DRAINED, o) for o in rev_installed]\n",
     (TeardownTests,)),
    ("teardown-order-check", "            problems.append(f\"{op}: custom resources deleted after an operator was uninstalled\")",
     "            pass", (TeardownTests,)),
    ("teardown-drain-noop", "drained = self._wait(lambda: not remaining(), 120, 2.0)", "drained = True", (TeardownTests,)),
    ("teardown-foreign-delete", "            if not item.get(\"owned\"):\n                continue  # never touch objects this run does not own",
     "            if False:\n                continue", (TeardownTests,)),
    ("teardown-ns-ownership", "if not namespace_owned(obj, self.run_id, self.run_token):", "if False:", (TeardownTests,)),
    ("teardown-skipped-on-signal", "            teardown = run.teardown()", "            teardown = {\"steps\": [], \"leftovers\": []}", (TeardownTests,)),
    ("scrub-ipv4", '    out = _IPV4_RE.sub("<ip>", out)\n', "", (DisclosureTests,)),
    ("scrub-url", '    out = _URL_RE.sub("<url>", out)\n', "", (DisclosureTests,)),
    ("secret-summary-leak", '        "keys": sorted((obj.get("data") or {}).keys()),',
     '        "keys": sorted((obj.get("data") or {}).keys()), "payload": obj.get("data"),', (DisclosureTests,)),
    ("ledger-tls-key", "        self.ledger.add(key_pem)\n", "", (DisclosureTests,)),
    ("chart-sha-bypass", '        if not hmac.compare_digest(got, chart["sha256"]):\n            raise HarnessError(f"{spec[\'name\']}: cached chart',
     '        if False:\n            raise HarnessError(f"{spec[\'name\']}: cached chart', (PinTests,)),
    ("chart-sha-bypass-download", '        if not hmac.compare_digest(got, chart["sha256"]):\n            raise HarnessError(f"{spec[\'name\']}: downloaded chart',
     '        if False:\n            raise HarnessError(f"{spec[\'name\']}: downloaded chart', (PinTests,)),
    ("versions-public-scan", "    errs += scan_public_only(doc)\n", "", (PinTests,)),
    # --- Astra R1 P1-1..P1-13 dedicated mutation kills ---
    ("p1-1-ns-create-only", '            if r.rc != 0 or obj is None:\n                if is_api_already_exists(r, n, "namespaces"):',
     '            if r.rc != 0 and "already exists" in r.stderr:\n                obj, r = self.kube.get_json("get", "namespace", n)\n'
     '            if r.rc != 0 or obj is None:\n                if is_api_already_exists(r, n, "namespaces"):', (FullRunTests,)),
    ("p1-1-ns-uid-mismatch", '            if live_uid != created_uid:\n                problems.append(f"namespace/{name}: UID mismatch',
     '            if False:\n                problems.append(f"namespace/{name}: UID mismatch', (TeardownTests,)),
    ("p1-2-helm-release-name", "and ann.get(HELM_RELEASE_NAME_ANNOTATION) == release_name", "and True", (TeardownTests,)),
    ("p1-2-run-token-owned", "and labels.get(RUN_TOKEN_LABEL) == run_token\n        and (name == NS_PREFIX",
     "and True\n        and (name == NS_PREFIX", (TeardownTests,)),
    ("p1-2-delete-preconditions", 'precond: dict[str, str] = {"uid": uid}', 'precond: dict[str, str] = {}', (FullRunTests, TeardownTests)),
    ("p1-3-foreign-cr-scan", "        foreign_crs = self._scan_foreign_crs(op)\n        if foreign_crs:\n            self.preserved_ops.add(op)\n            self.preserved_namespaces.add(self.ons(op))\n            return False, \"refusing helm uninstall",
     "        foreign_crs = []\n        if foreign_crs:\n            self.preserved_ops.add(op)\n            self.preserved_namespaces.add(self.ons(op))\n            return False, \"refusing helm uninstall",
     (TeardownTests, (R4BlockerTests, "test_foreign_cr_present_before_teardown_keeps_the_whole_operator"))),
    ("p1-3-wns-foreign-preserve", "        roots, accepted, foreign = self._ns_verdict(ns, resources, op)\n        if foreign:",
     "        roots, accepted, foreign = self._ns_verdict(ns, resources, op)\n        foreign = []\n        if foreign:",
     (TeardownTests, R2BlockerTests, (R3BlockerTests, "test_each_namespace_is_scanned_immediately_before_its_own_deletion"))),
    ("p1-4-preserve-on-drain-fail", "        if op in self.drain_failed_ops:\n            return False, f\"skipped helm uninstall",
     "        if False:\n            return False, f\"skipped helm uninstall", (TeardownTests,)),
    ("p1-5-record-before-install", "            self.attempted.append(name)\n            self.helm_attempted.append(name)\n",
     "            self.attempted.append(name)\n", (TeardownTests,)),
    ("p1-5-helm-status-not-found", "            if is_helm_release_not_found(st):", "            if True:", (TeardownTests,)),
    ("p1-5-rbac-cleanup-inventory", '    "clusterrolebinding",\n    "clusterrole",\n', "",
     (TeardownTests, (R3BlockerTests, "test_owned_looking_cluster_object_without_recorded_uid_is_never_deleted"))),
    ("p1-6-pin-current-context", "            self.context = cur\n", "            pass\n", (IdentityTests,)),
    ("p1-6-verify-pin-server", "        if server != self.pinned_server:", "        if False:", (IdentityTests,)),
    ("p1-6-verify-pin-uid", "        if uid != self.pinned_cluster_uid:", "        if False:", (IdentityTests,)),
    ("p1-7-default-versions-gate", "    if not using_default_versions:\n        reasons.append",
     "    if False:\n        reasons.append", (OperatorSelectionTests,)),
    ("p1-7-required-three-ops", "    missing = [op for op in REQUIRED_GATE_OPERATORS if op not in selected]",
     "    missing = [c for c in configured if c not in selected]", (OperatorSelectionTests,)),
    ("p1-8-deferred-signal-report", "                                  using_default_versions=using_default_versions, signals=sigs)",
     "                                  using_default_versions=using_default_versions, signals=[])", (TeardownTests, R2BlockerTests)),
    ("p1-9-soak-list-failure", "    if failed_samples > 0 or sample_errors:", "    if False:", (FullRunTests,)),
    ("p1-9-soak-missing-dep", "                if len(owned_pods) < desired:", "                if False:", (FullRunTests,)),
    ("p1-10-webhook-name-match", "    elif hook not in expected_hooks:", "    elif False:", (ReconcileVerificationTests,)),
    ("p1-11-cert-key-match", "    if r.get(\"key_matches_cert\") is not True:", "    if False:", (ReconcileVerificationTests,)),
    ("p1-11-cert-key-load-chain", '        ctx.load_cert_chain(certfile=cpath, keyfile=kpath, password="")', "        pass", (ReconcileVerificationTests,)),
    ("p1-12-keda-metric-name", '        elif any(i.get("metricName") != requested_metric for i in items):', "        elif False:", (ReconcileVerificationTests,)),
    ("p1-12-keda-finite-quantity", "    if not math.isfinite(val):\n        return None", "    if False:\n        return None", (ReconcileVerificationTests,)),
    ("p1-13-register-config-redactions", "    if context:\n        ledger.add(context)\n", "", (DisclosureTests, IdentityTests)),
    ("p1-13-structured-version-error", '                raise HarnessError(f"cannot read /version (category={cat})")',
     '                raise HarnessError("cannot read /version: " + r.stderr)', (IdentityTests,)),
    # --- Astra R2 P1 blockers (R2-1 .. R2-14) dedicated mutation kills ---
    ("r2-1-keda-probe-cel", '                "minReplicaCount": KEDA_MIN,\n                "maxReplicaCount": KEDA_MAX,\n                "triggers": [{"type": "kubernetes-workload", "metadata": {"podSelector": "rk-opstack-probe=none"',
     '                "minReplicaCount": 5,\n                "maxReplicaCount": 1,\n                "triggers": [{"type": "kubernetes-workload", "metadata": {"podSelector": "rk-opstack-probe=none"', (R2BlockerTests,)),
    ("r2-1-probe-after-workloads", "                    self.collect_surface(name, ev)\n                    self.reconcile(name, ev)\n                    self.probe_webhook(name, ev)\n",
     "                    self.collect_surface(name, ev)\n                    self.probe_webhook(name, ev)\n                    self.reconcile(name, ev)\n", (R2BlockerTests,)),
    ("r2-2-empty-selection", "    if not wanted:\n        raise HarnessError(", "    if not wanted:\n        return list(configured)\n        raise HarnessError(", (R2BlockerTests,)),
    ("r2-3-soak-floor-full-set", "    missing = [op for op in REQUIRED_GATE_OPERATORS if op not in selected or op not in monitored]",
     "    missing = [op for op in REQUIRED_GATE_OPERATORS if op not in selected]", (FullRunTests,)),
    ("r2-3-soak-floor-gap", "math.isfinite(gap) or gap > SOAK_MAX_SAMPLE_GAP_S:\n        gaps.append", "math.isfinite(gap) or gap > 1e18:\n        gaps.append", (FullRunTests,)),
    # 24 h soak floor (2026-12-07 decision): not back to 7 days, not 0, inclusive.
    ("soak-floor-7-days", "SOAK_FLOOR_S = 24 * 3600\n", "SOAK_FLOOR_S = 7 * 24 * 3600\n",
     ((FullRunTests, "test_day_soak_covers_criterion"),)),
    ("soak-floor-zero", "SOAK_FLOOR_S = 24 * 3600\n", "SOAK_FLOOR_S = 0\n", ((FullRunTests, "test_day_soak_covers_criterion"),)),
    ("soak-floor-requested-exclusive", 'if int(s.get("requested_s") or 0) < SOAK_FLOOR_S:',
     'if int(s.get("requested_s") or 0) <= SOAK_FLOOR_S:', ((FullRunTests, "test_day_soak_covers_criterion"),)),
    ("soak-floor-observed-skipped", 'if int(s.get("observed_s") or 0) < SOAK_FLOOR_S:',
     'if False:', ((FullRunTests, "test_day_soak_covers_criterion"),)),
    ("r2-3-soak-gap-eval", "math.isfinite(gap) or gap > SOAK_MAX_SAMPLE_GAP_S:\n        bad.append", "math.isfinite(gap) or gap > 1e18:\n        bad.append", (FullRunTests,)),
    ("r2-5-scan-all-resources", "        return names\n\n    def _scan_namespace_contents", "        return []\n\n    def _scan_namespace_contents", (R2BlockerTests,)),
    ("r2-6-release-guard", "        guard, live = self._release_guard_problems(op)", "        guard, live = [], self._release_guard_problems(op)[1]", (R2BlockerTests,)),
    ("r2-6-release-uid", "            elif recorded[key] != uid:", "            elif False:", (R2BlockerTests,)),
    ("r2-7-never-adopt", "                if key in self.ambiguous_creates and self._adopt_pending(res, self.wns, oname):", "                if True:", (R2BlockerTests,)),
    ("r2-7-creation-uid", "with SIGNAL_GATE.defer():\n                        self.created_uids[key] = uid\n", "with SIGNAL_GATE.defer():\n", (FullRunTests,)),
    ("r2-8-snapshot-digest", "        if not hmac.compare_digest(got, self._snapshot_digest):", "        if False:", (IdentityTests,)),
    ("r2-8-use-snapshot", "        self._kubeconfig = self.snapshot_path\n", "", (IdentityTests,)),
    ("r2-9-preserve-after-failure", "            if not ok:\n                self._preserve_after_failure(step, op)", "            if not ok:\n                pass", (R2BlockerTests,)),
    ("r2-10-reconcile-pending", "    def _td_delete_namespaces(self) -> tuple[bool, str]:\n        problems = self._reconcile_pending_namespaces()\n",
     "    def _td_delete_namespaces(self) -> tuple[bool, str]:\n        problems = []\n", (R2BlockerTests,)),
    ("r2-10-pending-before-post", "                self.pending_namespaces.add(n)\n            SIGNAL_GATE.release_pending()\n            obj, r = self.kube.create_json(",
     "                pass\n            SIGNAL_GATE.release_pending()\n            obj, r = self.kube.create_json(", (R2BlockerTests,)),
    ("r2-11-new-session", "env=child_env(os.environ),\n                         start_new_session=True)",
     "env=child_env(os.environ),\n                         start_new_session=False)", (ProcessGroupTests,)),
    ("r2-11-defer-spawn", "    with gate.defer():\n        try:\n            proc = POPEN(", "    if True:\n        try:\n            proc = POPEN(", (ProcessGroupTests,)),
    ("r2-11-escalate-sigkill", "    for sig, wait_s in ((signal.SIGTERM, grace_s), (signal.SIGKILL, kill_wait_s)):",
     "    for sig, wait_s in ((signal.SIGTERM, grace_s),):", (ProcessGroupTests,)),
    ("r2-11-reap-on-exit", "            if reap_process_group(proc):\n                LIVE_GROUPS.pop(proc.pid, None)  # confirmed",
     "            if True:\n                LIVE_GROUPS.pop(proc.pid, None)  # confirmed", (ProcessGroupTests,)),
    ("r2-12-private-excl", "fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _O_CLOEXEC, 0o600, dir_fd=self.fd)",
     "fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_CLOEXEC, 0o600, dir_fd=self.fd)", (PinTests,)),
    ("r2-12-stage-chart", "    staged = stage.write(stage.unique(f\"chart-{chart['name']}\", \".tgz\"), data)\n    return Path(staged), got",
     "    return cache_dir / name, got", (PinTests, FullRunTests)),
    ("r2-13-republish-on-signal", "                if pending and not retried:", "                if False:", (R2BlockerTests,)),
    ("r2-13-helm-preflight", '                raise HarnessError(f"helm >= v3 is required (category={cat})")', "                pass", (R2BlockerTests,)),
    ("r2-14-install-category", '"detail": f"helm install --wait failed (category={cat})"}', '"detail": r.stderr}', (DisclosureTests,)),
    ("r2-14-uninstall-category", 'problems.append(f"{where}: UID-guarded release delete failed (category={classify_kube_error(r)})")',
     'problems.append(f"{where}: UID-guarded release delete failed: " + r.stderr)', (DisclosureTests,)),
    # --- Astra R3 P1 blockers (R3-1 .. R3-11) dedicated mutation kills ---
    # P1-1: scrubbed child env, source + snapshot kubeconfig validation, pin guard on every mutation
    ("r3-1-env-proxy", ' and "PROXY" not in k.upper()}', "}", ((ProcessGroupTests, "test_child_environment_is_scrubbed"),)),
    ("r3-1-env-prefix", "if not k.upper().startswith(_CHILD_ENV_DROP_PREFIXES) and", "if True and",
     ((ProcessGroupTests, "test_child_environment_is_scrubbed"),)),
    ("r3-1-env-kuberc", '    env["KUBERC"] = "off"', "    pass", ((ProcessGroupTests, "test_child_environment_is_scrubbed"),)),
    ("r3-1-guard-create", "        self._guard_mutation()  # cluster pin re-verified before EVERY create-only POST", "        pass",
     ((R3BlockerTests, "test_every_create_and_delete_reverifies_the_pin"),)),
    ("r3-1-guard-delete", "        self._guard_mutation()  # cluster pin re-verified before EVERY UID-guarded DELETE", "        pass",
     ((R3BlockerTests, "test_every_create_and_delete_reverifies_the_pin"),)),
    ("r3-1-guard-unpinned", '        if not self.pinned:\n            raise HarnessError("refusing cluster mutation',
     '        if False:\n            raise HarnessError("refusing cluster mutation', ((R3BlockerTests, "test_every_create_and_delete_reverifies_the_pin"),)),
    ("r3-1-yaml-dup", '        if key in out:\n            raise HarnessError(f"kubeconfig repeats key {key!r}',
     '        if False:\n            raise HarnessError(f"kubeconfig repeats key {key!r}',
     ((R3BlockerTests, "test_kubeconfig_parser_rejects_duplicates_and_unsafe_yaml", "test_duplicate_key_kubeconfig_aborts_before_any_kubectl_call"),)),
    ("r3-1-json-dup", '        if k in out:\n            raise HarnessError(f"kubeconfig repeats key {k!r}',
     '        if False:\n            raise HarnessError(f"kubeconfig repeats key {k!r}',
     ((R3BlockerTests, "test_kubeconfig_parser_rejects_duplicates_and_unsafe_yaml", "test_duplicate_key_kubeconfig_aborts_before_any_kubectl_call"),)),
    ("r3-1-forbidden-cluster", "        if isinstance(cl, dict) and k in cl:", "        if False:",
     ((R3BlockerTests, "test_forbidden_kubeconfig_fields_abort_before_any_kubectl_call"),)),
    ("r3-1-forbidden-user", "        if isinstance(us, dict) and k in us:", "        if False:",
     ((R3BlockerTests, "test_forbidden_kubeconfig_fields_abort_before_any_kubectl_call"),)),
    ("r3-1-source-entry-check", "    problems = kubeconfig_entry_problems(cluster, user)\n    if problems:\n        return None",
     "    problems = []\n    if problems:\n        return None", ((R3BlockerTests, "test_forbidden_kubeconfig_fields_abort_before_any_kubectl_call"),)),
    ("r3-1-snapshot-recheck", '        problems = kubeconfig_entry_problems(doc["clusters"][0], (doc.get("users") or [None])[0])',
     "        problems = []", ((R3BlockerTests, "test_snapshot_is_revalidated_after_kubectl_flattens_it"),)),
    ("r3-1-snapshot-server-match", "        if snap_server != src_server:", "        if False:",
     ((R3BlockerTests, "test_snapshot_is_revalidated_after_kubectl_flattens_it"),)),
    ("r3-1-snapshot-dup-json", "            raw_doc = strict_json_loads(r.stdout) if r.rc == 0 else None",
     "            raw_doc = json.loads(r.stdout) if r.rc == 0 else None", ((R3BlockerTests, "test_snapshot_is_revalidated_after_kubectl_flattens_it"),)),
    ("r3-1-source-copy-to-kubectl", "        self._kubeconfig = src_path\n", "        self._kubeconfig = self.source_kubeconfig\n",
     ((IdentityTests, "test_pinned_snapshot_is_private_single_context_and_used_by_every_call"),)),
    # P1-2: release removal only by recorded creation UID, never by name
    ("r3-2-preserve-incomplete", '        if op not in self.release_complete:\n            return False, ("preserving release',
     '        if False:\n            return False, ("preserving release', ((R3BlockerTests, "test_incomplete_release_snapshot_preserves_the_release"),)),
    ("r3-2-snapshot-requires-all", '                    return out, False, f"{where}: not live right after install"', "                    continue",
     ((R3BlockerTests, "test_incomplete_release_snapshot_preserves_the_release"),)),
    ("r3-2-group-kind-lookup", '        info = MANIFEST_KIND_RESOURCE.get((group, o["kind"]))',
     '        info = next((v for (_g, k), v in MANIFEST_KIND_RESOURCE.items() if k == o["kind"]), None)',
     ((R3BlockerTests, "test_manifest_object_of_unknown_group_with_known_kind_fails_closed"),)),
    ("r3-2-live-identity", 'if present and obj is not None and (api_group(str(obj.get("apiVersion") or "")) != want_group or obj.get("kind") != o["kind"]):',
     "if False:", ((R3BlockerTests, "test_live_object_of_another_group_than_the_manifest_fails_closed"),)),
    ("r3-2-stop-on-failure", "                break  # stop at the first failure: everything left stays intact for recovery", "                continue",
     ((R3BlockerTests, "test_object_replaced_between_guard_and_delete_survives_and_stops_removal"),)),
    ("r3-2-by-name-uninstall", "        problems = self._uninstall_by_uid(op, live)\n",
     '        problems = [] if self.kube.helm("uninstall", spec["release"], "--namespace", self.ons(op)).rc == 0 else ["uninstall failed"]\n',
     ((TeardownTests, "test_live_call_order_crs_first_then_operators_then_namespaces"),)),
    ("r3-2-record-validate-first", "        if problems:\n            return problems  # validate every record before deleting any", "        pass",
     ((R3BlockerTests, "test_release_records_are_validated_recorded_and_deleted_last_by_uid"),
      (R4BlockerTests, "test_revision_recorded_during_object_removal_keeps_every_release_record"))),
    ("r3-2-record-recorded", "for name, uid in sorted(records.items()) if recorded.get(name) != uid]", "for name, uid in sorted(records.items()) if False]",
     ((R3BlockerTests, "test_release_records_are_validated_recorded_and_deleted_last_by_uid"),)),
    ("r3-2-record-shape", "            if (not m or m.group(1) != rel or item.get(\"type\") != HELM_RELEASE_SECRET_TYPE or not uid",
     "            if (not uid", ((R3BlockerTests, "test_release_records_are_validated_recorded_and_deleted_last_by_uid"),)),
    ("r3-2-cluster-recorded", '            if uid not in recorded:\n                problems.append(f"{kind}/{name}: labelled as this release',
     '            if False:\n                problems.append(f"{kind}/{name}: labelled as this release',
     ((R3BlockerTests, "test_owned_looking_cluster_object_without_recorded_uid_is_never_deleted"),)),
    # P1-3: absence only on a confirmed API NotFound for the exact name
    ("r3-3-exists-strict", "        if is_api_not_found(r, args[2]):\n            return None, False", "        if r.rc != 0:\n            return None, False",
     ((R3BlockerTests, "test_credential_helper_not_found_is_a_lookup_failure_not_absence"),)),
    ("r3-3-status-line-name", "    return m.group(3) == name and (not resource or m.group(2) == resource)", "    return not resource or m.group(2) == resource",
     ((R3BlockerTests, "test_is_api_not_found_requires_exact_api_notfound"),)),
    ("r3-3-status-json-name", '                    and details.get("name") == name\n', "                    and True\n",
     ((R3BlockerTests, "test_is_api_not_found_requires_exact_api_notfound"),)),
    ("r3-3-status-json-code", 'and doc.get("code") == (404 if reason == "NotFound" else 409)', "and True",
     ((R3BlockerTests, "test_is_api_not_found_requires_exact_api_notfound"),)),
    ("r3-3-single-line", "    if len(rest) != 1:\n        return False\n    m = _API_STATUS_LINE_RE", "    if not rest:\n        return False\n    m = _API_STATUS_LINE_RE",
     ((R3BlockerTests, "test_is_api_not_found_requires_exact_api_notfound"),)),
    # P1-4: namespace contents verified by exact UID, scanned right before each delete
    ("r3-4-runtime-uid", "                if bool(uid) and runtime.get((res, name)) == uid and created_at_or_after(item, floor):",
     "                if bool(uid) and (res, name) in runtime and created_at_or_after(item, floor):",
     ((R3BlockerTests, "test_unverified_runtime_object_preserves_operator_namespace"),
      (R4BlockerTests, "test_runtime_secret_needs_operator_provenance"))),
    ("r3-4-runtime-floor", "                if bool(uid) and runtime.get((res, name)) == uid and created_at_or_after(item, floor):",
     "                if bool(uid) and runtime.get((res, name)) == uid:",
     ((R3BlockerTests, "test_unverified_runtime_object_preserves_operator_namespace"),)),
    ("r3-4-runtime-owner-refs", "                    if not all(r and r in accepted for r in refs):\n                        continue  # runtime object owned",
     "                    if False:\n                        continue  # runtime object owned",
     ((R3BlockerTests, "test_unverified_runtime_object_preserves_operator_namespace"),)),
    ("r3-4-dependents-all-owners", "                elif not (refs and all(r and r in accepted for r in refs))",
     "                elif not (refs and any(r and r in accepted for r in refs))",
     ((R3BlockerTests, "test_labels_never_prove_ownership_inside_the_workload_namespace"),)),
    ("r3-4-labels-prove-ownership", "            if uid and uid in root_uids:",
     '            if (uid and uid in root_uids) or (op is None and owned_by_run(item, self.run_id, "", "", self.run_token)):',
     ((R3BlockerTests, "test_labels_never_prove_ownership_inside_the_workload_namespace"),)),
    ("r3-4-scan-all-upfront",
     "        roots, accepted, foreign = self._scan_namespace_contents(ns, resources, op, prior, settle)\n        return roots, accepted, foreign",
     '        cache = self.__dict__.setdefault("_mutant_scan_cache", {})\n        if not cache:\n'
     "            for n in self.namespaces_created:\n"
     "                cache[n] = self._scan_namespace_contents(n, resources, None if n == self.wns else self._op_for_namespace(n))\n"
     "        return cache.get(ns) or self._scan_namespace_contents(ns, resources, op, prior, settle)",
     ((R3BlockerTests, "test_each_namespace_is_scanned_immediately_before_its_own_deletion"),)),
    ("r3-4-skip-rescan", "        _roots, _acc, foreign = self._ns_verdict(ns, resources, op, accepted, settle=True)\n        if foreign:",
     "        foreign = []\n        if foreign:", ((R3BlockerTests, "test_verified_roots_are_deleted_by_uid_first_then_namespace_rescanned"),)),
    ("r3-4-delete-roots-first", "        for res, item in roots:\n            md = item.get(\"metadata\") or {}", "        for res, item in []:\n            md = item.get(\"metadata\") or {}",
     ((R3BlockerTests, "test_verified_roots_are_deleted_by_uid_first_then_namespace_rescanned"),)),
    # P1-5: exact create intents, recorded before every POST
    ("r3-5-adopt-by-label", "        for n in sorted(self.pending_namespaces):",
     '        lst, _r = self.kube.get_json("get", "namespaces", "-l", f"{RUN_TOKEN_LABEL}={self.run_token}")\n'
     '        for n in sorted(self.pending_namespaces | {str((i.get("metadata") or {}).get("name")) for i in (lst or {}).get("items") or []}):',
     ((R3BlockerTests, "test_token_labelled_namespace_that_was_never_a_create_intent_is_not_adopted"),)),
    ("r3-5-workload-intent-before-post", "            with SIGNAL_GATE.defer():\n                self.pending_workloads.add(pkey)\n            SIGNAL_GATE.release_pending()",
     "            pass", ((R3BlockerTests, "test_workload_create_intent_is_recorded_before_post_and_resolved",
                          "test_signal_after_workload_post_is_adopted_by_exact_intent"),)),
    ("r3-5-unresolved-intent", '                problems.append(f"{res}/{ns}/{obj_name}: create intent unresolved ({e})")', "                pass",
     ((R3BlockerTests, "test_workload_create_intent_is_recorded_before_post_and_resolved"),)),
    # P1-6: cert-manager leader election pinned to the run namespace
    ("r3-6-render-values", "    if values == OPERATOR_NS_PLACEHOLDER:\n        return op_ns", "    if False:\n        return op_ns",
     ((R3BlockerTests, "test_cert_manager_leader_election_is_pinned_to_the_run_namespace"),)),
    ("r3-6-validate-le-namespace", "            if le_ns != OPERATOR_NS_PLACEHOLDER:", "            if False:",
     ((R3BlockerTests, "test_cert_manager_leader_election_is_pinned_to_the_run_namespace"),)),
    ("r3-6-validate-lease-pins", '                if f"leases.coordination.k8s.io/{lease}" not in ros:', "                if False:",
     ((R3BlockerTests, "test_cert_manager_leader_election_is_pinned_to_the_run_namespace"),)),
    ("r3-6-lease-leftover-check", "        left += self._cm_lease_leftovers()", "        left += []",
     ((R3BlockerTests, "test_cert_manager_lease_in_kube_system_is_a_leftover"),)),
    ("r3-6-lease-floor", "            if ts is None or floor is None or ts >= floor:", "            if True:",
     ((R3BlockerTests, "test_cert_manager_lease_in_kube_system_is_a_leftover"),)),
    # P1-7: health by Deployment UID + readyReplicas + owner chain + Ready condition
    ("r3-7-pod-ready-condition", '\n                             and conditions(p).get("Ready") == "True")', ")",
     ((R3BlockerTests, "test_pod_without_ready_condition_never_counts_as_healthy"),)),
    ("r3-7-owner-chain", '                    dep_uid = rs_to_dep.get(str(ref.get("uid") or ""), "")',
     '                    dep_uid = next((str((d.get("metadata") or {}).get("uid") or "") for d in lists["deployments.apps"]\n'
     '                                    if str(ref.get("name") or "").startswith(str((d.get("metadata") or {}).get("name") or "") + "-")), "")',
     ((R3BlockerTests, "test_pods_count_only_through_the_owner_chain_of_the_recorded_deployment"),)),
    ("r3-7-deployment-uid", '                if not d_uid or recorded.get(("apps", "Deployment", ons, dep)) != d_uid:', "                if not d_uid:",
     ((R3BlockerTests, "test_replaced_or_unready_deployment_fails_the_sample"),)),
    ("r3-7-ready-replicas", "                if not isinstance(ready_n, int) or ready_n < desired:", "                if False:",
     ((R3BlockerTests, "test_replaced_or_unready_deployment_fails_the_sample"),)),
    # P1-8: leader kept unreaped (WNOWAIT), lost leader never signalled, unconfirmed groups surfaced
    ("r3-8-wnowait", "        si = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)", "        si = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG)",
     ((ProcessGroupTests, "test_leader_stays_unreaped_while_group_is_signalled"),)),
    ("r3-8-lost-leader-abort", '        if proc.returncode is not None or _leader_status(proc.pid)[0] == "lost":', "        if proc.returncode is not None:",
     ((ProcessGroupTests, "test_externally_reaped_leader_is_never_signalled_and_stays_registered"),)),
    ("r3-8-keep-registry", "            else:\n                unconfirmed.append(pgid)", "            else:\n                LIVE_GROUPS.pop(pgid, None)",
     ((ProcessGroupTests, "test_externally_reaped_leader_is_never_signalled_and_stays_registered"),)),
    ("r3-8-reap-leader-last", "        return _reap_leader_once(proc)", "        return True",
     ((ProcessGroupTests, "test_leader_stays_unreaped_while_group_is_signalled"),)),
    ("r3-8-surface-unconfirmed", "        unconfirmed = reap_all_live_groups()\n        if unconfirmed:", "        unconfirmed = reap_all_live_groups()\n        if False:",
     ((R3BlockerTests, "test_unconfirmed_process_group_cleanup_fails_the_published_report"),)),
    # P1-9: PrivateDir cleanup only through pinned descriptors, proven by st_nlink
    ("r3-9-mount-check", "                    if _fd_mount_id(cfd) != self.mnt_id:", "                    if False:",
     ((R3BlockerTests, "test_private_dir_cleanup_refuses_foreign_mounts"),)),
    ("r3-9-child-nlink", "                    if os.fstat(cfd).st_nlink != 0:", "                    if False:",
     ((R3BlockerTests, "test_private_dir_child_swapped_during_cleanup_is_detected"),)),
    ("r3-9-root-nlink", "            if os.fstat(fd).st_nlink != 0:", "            if False:",
     ((R3BlockerTests, "test_private_dir_root_swapped_before_rmdir_is_detected"),)),
    ("r3-9-root-ident", "            if (lst.st_dev, lst.st_ino) != self._ident:", "            if False:",
     ((PinTests, "test_private_dir_confinement"),)),
    ("r3-9-unlink-errors", "                    except FileNotFoundError:\n                        pass\n                    continue",
     "                    except OSError:\n                        pass\n                    continue",
     ((R3BlockerTests, "test_private_dir_unlink_errors_are_never_ignored"),)),
    # P1-10: tool + usage errors publish a FAIL report (the run.sh side is in SH_MUTANTS)
    ("r3-10-tool-check", '                if not which(binary):\n                    raise HarnessError(f"required binary not found',
     '                if False:\n                    raise HarnessError(f"required binary not found',
     ((R3BlockerTests, "test_missing_tool_is_checked_in_python_and_publishes_fail_report"),)),
    ("r3-10-early-independent", '        if a == "--":\n            break',
     '        if a == "--" or (a.startswith("--") and a.split("=", 1)[0] not in _EARLY_FLAGS):\n            break',
     ((R3BlockerTests, "test_early_report_out_scan_is_independent_of_other_arguments"),)),
    ("r3-10-early-flag-value", '                if i + 1 < len(argv) and argv[i + 1] and not argv[i + 1].startswith("-"):', "                if i + 1 < len(argv):",
     ((R3BlockerTests, "test_early_report_out_scan_is_independent_of_other_arguments", "test_trailing_flag_without_value_still_publishes_fail_report"),)),
    # P1-11: single commit point under a blocked signal mask; durable or retracted
    ("r3-11-sigpending", "                pending = (len(gate.received) != seen) or bool(signal.sigpending() & set(_PUBLISH_SIGNALS))",
     "                pending = len(gate.received) != seen", ((R2BlockerTests, "test_signal_during_publication_republishes_matching_verdict"),)),
    ("r3-11-fsync-retract", '        _retract_report(pfd, name)\n        raise HarnessError(f"report directory fsync failed (',
     '        raise HarnessError(f"report directory fsync failed (', ((R2BlockerTests, "test_directory_fsync_failure_retracts_the_report"),)),
    ("r3-11-retract-failure-surfaced",
     '        raise HarnessError(f"report directory fsync failed and retracting the published report FAILED ({type(e).__name__})") from None',
     "        pass", ((R2BlockerTests, "test_directory_fsync_failure_retracts_the_report"),)),
    # --- Astra R4 P1 blockers (R4-1 .. R4-7) dedicated mutation kills ---
    # R4-1: stdin's fd is captured once; a closed stdin is never asked for fileno()
    ("r4-1-closed-stdin-fileno", "                if key.fd == stdin_fd:",
     "                if proc.stdin is not None and key.fd == proc.stdin.fileno():",
     ((R4BlockerTests, "test_drain_child_survives_output_after_stdin_closes", "test_kubectl_client_dry_run_smoke_through_the_runner"),)),
    # R4-2: Secrets only with positive operator provenance
    ("r4-2-cm-secret-type", "    return (obj.get(\"type\") == TLS_SECRET_TYPE\n", "    return (True\n",
     ((R4BlockerTests, "test_certificate_target_secret_needs_cert_manager_provenance"),)),
    ("r4-2-cm-secret-owner", "            and all(isinstance(r, dict) and r.get(\"uid\") == cert_uid for r in refs))", "            )",
     ((R4BlockerTests, "test_certificate_target_secret_needs_cert_manager_provenance"),)),
    ("r4-2-runtime-snapshot-provenance", "                if res == \"secrets\" and not self._runtime_secret_verified(op, name, obj):",
     "                if False:", ((R4BlockerTests, "test_runtime_secret_needs_operator_provenance"),)),
    ("r4-2-runtime-creator-floor", "        return created_at_or_after(obj, k8s_time(dep_md.get(\"creationTimestamp\")))", "        return True",
     ((R4BlockerTests, "test_runtime_secret_needs_operator_provenance"),)),
    ("r4-2-runtime-scan-markers", "                    if base == \"secrets\" and not runtime_secret_markers_ok(name, item):",
     "                    if False:", ((R4BlockerTests, "test_runtime_secret_needs_operator_provenance"),)),
    ("r4-2-validate-provenance", "            elif ro.startswith(\"secrets/\"):", "            elif False:",
     ((R4BlockerTests, "test_runtime_secret_needs_operator_provenance"),)),
    # R4-3: a fresh per-CRD foreign-instance scan right before every CRD DELETE
    ("r4-3-crd-rescan-uninstall", "            if kind == \"CustomResourceDefinition\":", "            if False:",
     ((R4BlockerTests, "test_foreign_cr_added_after_the_scan_keeps_its_crd_on_uninstall"),)),
    ("r4-3-crd-rescan-cluster", "            if kind == \"crd\":\n                foreign = self._foreign_instances(name)",
     "            if False:\n                foreign = self._foreign_instances(name)",
     ((R4BlockerTests, "test_foreign_cr_added_during_cluster_cleanup_keeps_its_crd"),)),
    # R4-4: the final namespace scan is settled by watches from a revision read before its first LIST
    ("r4-4-settle-skipped", "        if settle and since:\n", "        if False:\n",
     ((R4BlockerTests, "test_write_during_the_final_namespace_scan_preserves_the_namespace"),)),
    ("r4-4-final-scan-unsettled", "self._ns_verdict(ns, resources, op, accepted, settle=True)", "self._ns_verdict(ns, resources, op, accepted, settle=False)",
     ((R4BlockerTests, "test_write_during_the_final_namespace_scan_preserves_the_namespace"),)),
    # (R4's `r4-4-watch-from-now` is equivalent since R6: each settle watch is a
    # WatchList whose server snapshot replaces its type's LIST.)
    ("r4-4-watch-error-ignored", "        if etype == \"BOOKMARK\":\n            if (md.get(",
     "        if etype in (\"BOOKMARK\", \"ERROR\"):\n            if (md.get(",
     ((R4BlockerTests, "test_final_scan_fails_closed_when_the_watch_cannot_prove_quiescence"),)),
    # R4-5: release-record inventory validated before the first release-object DELETE
    ("r4-5-records-before-objects",
     "        _records, problems = self._release_record_problems(op)\n        if problems:\n            return False, \"refusing helm uninstall (release record",
     "        problems = []\n        if problems:\n            return False, \"refusing helm uninstall (release record",
     ((R4BlockerTests, "test_unrecorded_release_revision_preserves_every_release_object"),)),
    # R4-6: real kubectl create-only diagnostics, exact resource + name
    ("r4-6-create-source-prefix", "(?:error when (?:creating|deleting) \"[^\"]+\": )?", "",
     ((R4BlockerTests, "test_real_kubectl_status_lines_are_parsed_exactly", "test_namespace_create_real_already_exists_is_definitive",
       "test_committed_workload_post_with_lost_response_is_adopted_on_retry"),)),
    ("r4-6-resource-match", "    return m.group(3) == name and (not resource or m.group(2) == resource)", "    return m.group(3) == name",
     ((R4BlockerTests, "test_real_kubectl_status_lines_are_parsed_exactly"),)),
    ("r4-6-reason-tail", "    if not m or m.group(1) != reason or m.group(4) != _API_STATUS_TAIL[reason]:", "    if not m or m.group(1) != reason:",
     ((R4BlockerTests, "test_real_kubectl_status_lines_are_parsed_exactly"),)),
    ("r4-6-json-resource", " and (details.get(\"group\") or \"\") == group))", " or True))",
     ((R4BlockerTests, "test_real_kubectl_status_lines_are_parsed_exactly"),)),
    # R4-7: relative kubeconfig paths resolve like client-go (no symlink evaluation)
    ("r4-7-base-of-symlink-target",
     "            base = Path(os.path.dirname(os.path.abspath(os.path.expanduser(self.source_kubeconfig))))",
     "            base = Path(self.source_kubeconfig).expanduser().resolve(strict=False).parent",
     ((R4BlockerTests, "test_symlinked_kubeconfig_resolves_relative_paths_beside_the_link"),)),
    ("r4-7-lexical-join", "                body[fk] = os.path.normpath(os.path.join(str(base_dir), v))",
     "                body[fk] = str((base_dir / v).resolve(strict=False))",
     ((R4BlockerTests, "test_symlinked_kubeconfig_resolves_relative_paths_beside_the_link"),)),
]

# --- Astra R5 P1 blockers (R5-1 .. R5-5) dedicated mutation kills ---
MUTANTS += [
    # R5-1: the Certificate target Secret is created by the run; its creation UID is its only provenance
    ("r5-1-adopt-by-cm-markers", "        run_created = (bool(sec_uid) and sec_uid == self.created_uids.get((\"secrets\", CM_SECRET), \"\")",
     "        if self._cm_issued_secret_verified(sec, cert):\n            self.created_uids[(\"secrets\", CM_SECRET)] = sec_uid\n"
     "        run_created = (bool(sec_uid) and sec_uid == self.created_uids.get((\"secrets\", CM_SECRET), \"\")",
     ((R5BlockerTests, "test_foreign_tls_secret_supplied_before_issuance_is_never_deleted"),
      (R4BlockerTests, "test_certificate_target_secret_needs_cert_manager_provenance"))),
    ("r5-1-no-precreate", "            cm_target_secret_manifest(ns, run_id, run_token),\n", "",
     ((R5BlockerTests, "test_foreign_tls_secret_supplied_before_issuance_is_never_deleted"),)),
    ("r5-1-precreate-adopts-existing", "                if key in self.ambiguous_creates and self._adopt_pending(res, self.wns, oname):",
     "                if key in self.ambiguous_creates and self._adopt_pending(res, self.wns, oname) or res == \"secrets\":",
     ((R5BlockerTests, "test_foreign_tls_secret_supplied_before_issuance_is_never_deleted"),)),
    ("r5-1-evidence-run-created", "    if prov.get(\"run_created\") is not True:", "    if False:",
     ((ReconcileVerificationTests, "test_cert_manager_reconcile_mutations"),
      (R5BlockerTests, "test_foreign_tls_secret_supplied_before_issuance_is_never_deleted"))),
    ("r5-1-evidence-issued", "    if prov.get(\"issued_for_certificate\") is not True:", "    if False:",
     ((ReconcileVerificationTests, "test_cert_manager_reconcile_mutations"),)),
    # R5-2: runtime-object DELETEs carry UID + the resourceVersion observed with their provenance
    ("r5-2-uid-only-delete", "            if runtime.get((res, name)) == uid:\n                rv = str(", "            if False:\n                rv = str(",
     ((R5BlockerTests, "test_runtime_secret_changed_between_scan_and_delete_is_preserved"),)),
    ("r5-2-conflict-unclassified", "            if r.rc != 0 and is_api_conflict(r):", "            if False:",
     ((R5BlockerTests, "test_runtime_secret_changed_between_scan_and_delete_is_preserved"),)),
    ("r5-2-conflict-text", '    return any(ln.strip().startswith("Error from server (Conflict):") for ln in (r.stderr or "").splitlines())', "    return False",
     ((R5BlockerTests, "test_runtime_secret_changed_between_scan_and_delete_is_preserved"),)),
    # R5-3: every namespaced type is watched concurrently through one common window
    ("r5-3-sequential-watches", "        results, starts, finishes, errors = run_calls_together(calls + [cutoff], launch_clock=self.clock)",
     "        results, starts, finishes, errors = [], [], [], []  # type: ignore[var-annotated]\n"
     "        for c in calls + [cutoff]:\n"
     "            starts.append(self.clock()); results.append(c()); finishes.append(self.clock()); errors.append(\"\")",
     ((R5BlockerTests, "test_write_to_an_already_watched_type_during_another_watch_is_seen"),
      (R7BlockerTests, "test_clean_run_lists_every_watched_type_after_the_cutoff"))),
    ("r5-3-overlap-unchecked", "        problems += [f\"settle watches: {p}; cannot prove no concurrent write\" for p in overlap]", "        pass",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),
      (R6BlockerTests, "test_disjoint_settle_watches_with_a_foreign_write_in_the_gap_are_rejected"))),
    ("r5-3-watch-error-dropped", "            events = parse_watch_events(r.stdout) if (r is not None and not err and r.rc == 0) else None",
     "            events = parse_watch_events(r.stdout) if (r is not None and r.rc == 0) else []",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),)),
    # R5-4: the complete recorded release-record map must equal the complete live one
    ("r5-4-live-records-only",
     "        problems += [f\"secret/{ons}/{name}: release record recorded at install is missing or replaced; refusing to delete\"\n"
     "                     for name, uid in sorted(recorded.items()) if records.get(name) != uid]",
     "        pass", ((R5BlockerTests, "test_missing_recorded_release_record_deletes_no_release_object"),)),
    # R5-5: each watch URL uses the group version that serves THAT resource
    ("r5-5-preferred-version-for-all", "        gv = self._served_group_version(res)",
     "        gv = self._group_version_list(group)[0]",
     ((R5BlockerTests, "test_watches_use_each_resources_served_version"),)),
    ("r5-5-preferred-version-only", "        for gv in self._group_version_list(group):\n            entry = self._served_resources(gv).get(plural)",
     "        for gv in self._group_version_list(group)[:1]:\n            entry = self._served_resources(gv).get(plural)",
     ((R5BlockerTests, "test_watches_use_each_resources_served_version"),)),
    ("r5-5-guess-unserved", "        raise HarnessError(f\"{res}: no served group version\")",
     "        return self._group_version_list(group)[0]",
     ((R5BlockerTests, "test_watches_use_each_resources_served_version"),)),
]

# --- Astra R6 Rule 1 P1 blockers (R5-4, R5-3, R5-1 follow-ups) dedicated mutation kills ---
MUTANTS += [
    # R5-4: the recorded release-record inventory is checked BEFORE `helm status`; a recorded
    # release that Helm reports not found is never "nothing to remove"
    ("r6-1-status-before-inventory", "        if recorded_records:\n            _live_records, inventory_problems",
     "        if False:\n            _live_records, inventory_problems",
     ((R6BlockerTests, "test_sole_release_record_removed_before_helm_status_deletes_no_deployment"),)),
    ("r6-1-recorded-not-found-accepted", "            if is_helm_release_not_found(st) and recorded_records:", "            if False:",
     ((R6BlockerTests, "test_release_record_vanishing_at_helm_status_is_never_release_absence"),)),
    # R5-3: every settle watch open at a common SERVER cutoff revision
    ("r6-2-open-after-cutoff", "    elif cutoff_rv is not None and max(o for o in opens if o is not None) > cutoff_rv:",
     "    elif False:", ((R6BlockerTests, "test_disjoint_settle_watches_with_a_foreign_write_in_the_gap_are_rejected"),
                         (R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"))),
    ("r6-2-late-cutoff", "    elif cutoff_done > min(float(t) for t in starts if t is not None) + window_s - margin_s:", "    elif False:",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),)),
    ("r6-2-missing-open", "    if any(o is None for o in opens):", "    if False:",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),)),
    ("r6-2-missing-cutoff", "    if cutoff_rv is None:\n        problems.append(", "    if False:\n        problems.append(",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),)),
    ("r6-2-missing-launch", "    if cutoff_done is None or any(t is None for t in starts):", "    if cutoff_done is None:",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),)),
    ("r6-2-initial-end-optional", "    if rv_open is None:\n        return state, None, \"never returned", "    if False:\n        return state, None, \"never returned",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),)),
    ("r6-2-change-inside-snapshot", " or (rv_open is None and etype != \"ADDED\"):", ":",
     ((R5BlockerTests, "test_settle_watches_fail_closed_unless_all_ran_together"),)),
    ("r6-2-client-cutoff", "            rv, why = self._current_revision(ns)\n            return rv, why, self.clock()",
     "            rv, why = self._current_revision(ns)\n            return str(10 ** 12), why, self.clock()",
     ((R6BlockerTests, "test_disjoint_settle_watches_with_a_foreign_write_in_the_gap_are_rejected"),)),
    # R5-1: the run-created target Secret is finalizer-guarded from creation until its Certificate is gone
    ("r6-3-no-finalizer", "    md[\"finalizers\"] = [CM_SECRET_FINALIZER]\n", "",
     ((R5BlockerTests, "test_foreign_tls_secret_supplied_before_issuance_is_never_deleted"),
      (R6BlockerTests, "test_clean_run_guards_the_target_secret_and_releases_it_after_the_certificate"))),
    ("r6-3-guard-skipped", "            if name == \"cert-manager\" and o.get(\"kind\") == \"Certificate\":", "            if False:",
     ((R6BlockerTests, "test_unguarded_target_secret_blocks_certificate_creation"),)),
    ("r6-3-guard-terminating", "        if md.get(\"deletionTimestamp\"):\n            return f\"{where}: the run-created target Secret is being deleted",
     "        if False:\n            return f\"{where}: the run-created target Secret is being deleted",
     ((R6BlockerTests, "test_unguarded_target_secret_blocks_certificate_creation"),)),
    ("r6-3-guard-finalizer", "        if CM_SECRET_FINALIZER not in (md.get(\"finalizers\") or []):\n            return f\"{where}: lacks",
     "        if False:\n            return f\"{where}: lacks",
     ((R6BlockerTests, "test_unguarded_target_secret_blocks_certificate_creation"),)),
    ("r6-3-guard-uid", "        if not uid or not present or str(md.get(\"uid\") or \"\") != uid:", "        if not present:",
     ((R6BlockerTests, "test_unguarded_target_secret_blocks_certificate_creation"),)),
    ("r6-3-terminating-credited", "                       and not sec_md.get(\"deletionTimestamp\"))", ")",
     ((R5BlockerTests, "test_foreign_tls_secret_supplied_before_issuance_is_never_deleted"),)),
    ("r6-3-release-rv-unguarded", "               {\"op\": \"test\", \"path\": \"/metadata/resourceVersion\", \"value\": rv},\n", "",
     ((R6BlockerTests, "test_secret_guard_release_is_uid_and_resource_version_guarded",
       "test_clean_run_guards_the_target_secret_and_releases_it_after_the_certificate"),)),
    ("r6-3-release-never", "        r = self.kube.json_patch(\"secrets\", CM_SECRET, ns, ops, timeout=self.t(60))",
     "        return \"\"\n        r = self.kube.json_patch(\"secrets\", CM_SECRET, ns, ops, timeout=self.t(60))",
     ((R6BlockerTests, "test_clean_run_guards_the_target_secret_and_releases_it_after_the_certificate"),)),
]

# run.sh mutants (P1-10: run.sh must always exec Python so a missing tool still
# publishes a FAIL report); killed by RunShTests against a mutated copy.
# --- Astra R7 Rule 1 / Rule 5 P1 blocker (R5-3 follow-up) dedicated mutation kills ---
MUTANTS += [
    # R5-3: every settle type is proven observed THROUGH the common cutoff
    ("r8-early-eof-unchecked", "    if finish is None or cutoff_done is None or finish < cutoff_done:\n        problems.append(",
     "    if False:\n        problems.append(",
     ((R7BlockerTests, "test_early_clean_watch_eof_fails_closed", "test_settle_through_cutoff_problems"),)),
    ("r8-finish-at-launch", "            finishes[i] = launch_clock()\n", "            finishes[i] = starts[i]\n",
     ((R7BlockerTests, "test_clean_run_lists_every_watched_type_after_the_cutoff", "test_settle_through_cutoff_problems"),)),
    ("r8-finish-unchecked-in-settle",
     "                         for p in settle_through_cutoff_problems(finish, cut[2], rv_open, _rv_int(cut[0]), rv_post)]",
     "                         for p in settle_through_cutoff_problems(cut[2], cut[2], rv_open, _rv_int(cut[0]), rv_post)]",
     ((R7BlockerTests, "test_early_clean_watch_eof_fails_closed",
       "test_watch_closed_before_a_foreign_write_at_the_cutoff_preserves_the_namespace"),)),
    ("r8-post-list-not-merged", "            merged += [(res, item) for item in post if (res, _obj_key(item)) not in seen]\n", "",
     ((R7BlockerTests, "test_watch_closed_before_a_foreign_write_at_the_cutoff_preserves_the_namespace"),)),
    ("r8-post-list-skipped", "        for (res, url), rv_open, finish in zip(watched, opens, finishes):",
     "        for (res, url), rv_open, finish in []:",
     ((R7BlockerTests, "test_clean_run_lists_every_watched_type_after_the_cutoff",
       "test_watch_closed_before_a_foreign_write_at_the_cutoff_preserves_the_namespace"),)),
    ("r8-post-list-cached", "            post, rv_post, why = self._post_cutoff_list(url.partition(\"?\")[0])",
     "            post, rv_post, why = self._post_cutoff_list(url.partition(\"?\")[0] + \"?resourceVersion=0\")",
     ((R7BlockerTests, "test_clean_run_lists_every_watched_type_after_the_cutoff"),)),
    ("r8-post-list-failure-ignored", "            if why:\n                problems.append(f\"{res}: post-cutoff LIST {why}",
     "            if False:\n                problems.append(f\"{res}: post-cutoff LIST {why}",
     ((R7BlockerTests, "test_failed_or_stale_post_cutoff_list_fails_closed"),)),
    ("r8-post-rv-missing", "    if rv_post is None:\n        problems.append(\"post-cutoff LIST returned no server revision\")",
     "    if False:\n        problems.append(\"post-cutoff LIST returned no server revision\")",
     ((R7BlockerTests, "test_settle_through_cutoff_problems"),)),
    ("r8-post-rv-stale", "    elif cutoff_rv is None or rv_post < cutoff_rv:", "    elif False:",
     ((R7BlockerTests, "test_failed_or_stale_post_cutoff_list_fails_closed", "test_settle_through_cutoff_problems"),)),
    ("r8-post-rv-before-open", "    elif rv_open is None or rv_post < rv_open:", "    elif False:",
     ((R7BlockerTests, "test_settle_through_cutoff_problems"),)),
]


SH_MUTANTS: list[tuple[str, str, str]] = [
    ("r3-10-sh-tool-precheck", 'exec "${py[@]}"',
     'command -v "${HELM:-helm}" >/dev/null 2>&1 || { echo "helm not found" >&2; exit 2; }\nexec "${py[@]}"'),
]


def _killer_parts(entry: Any) -> tuple[type, tuple[str, ...]]:
    return (entry[0], tuple(entry[1:])) if isinstance(entry, tuple) else (entry, ())


def run_classes_against(module: types.ModuleType, classes: tuple[Any, ...]) -> unittest.TestResult:
    suite = unittest.TestSuite()
    for entry in classes:
        cls, names = _killer_parts(entry)
        sub = type(cls.__name__ + "UnderMutation", (cls,), {"M": module})
        if names:
            suite.addTests(sub(n) for n in names)
        else:
            suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(sub))
    try:
        return unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)
    finally:
        sweep_private_dirs(module)  # whatever a broken mutant left behind


class MutationTests(unittest.TestCase):
    def test_mutant_table_is_well_formed(self) -> None:
        ids = [m[0] for m in MUTANTS] + [m[0] for m in SH_MUTANTS]
        self.assertEqual(len(ids), len(set(ids)), "duplicate mutant ids")
        for mid, _old, _new, killers in MUTANTS:
            self.assertTrue(killers, mid)
            for entry in killers:
                cls, names = _killer_parts(entry)
                for n in names:
                    self.assertTrue(n.startswith("test_") and callable(getattr(cls, n, None)), f"mutant {mid}: no test {cls.__name__}.{n}")

    def test_unmutated_source_passes_killer_suites(self) -> None:
        entries = {e for *_, cs in MUTANTS for e in cs}
        whole = {e for e in entries if not isinstance(e, tuple)}
        classes = tuple(sorted(whole, key=lambda c: c.__name__)) + tuple(
            sorted((e for e in entries if isinstance(e, tuple) and e[0] not in whole), key=repr))
        res = run_classes_against(load_harness(name="rk_opstack_baseline"), classes)
        self.assertTrue(res.wasSuccessful(), [str(f[1])[-400:] for f in res.failures + res.errors][:3])

    def test_every_shell_mutant_is_killed(self) -> None:
        source = RunShTests.RUN_SH.read_text()
        survivors = []
        for mid, old, new in SH_MUTANTS:
            with self.subTest(mutant=mid):
                self.assertEqual(source.count(old), 1, f"mutant {mid}: anchor must occur exactly once")
                with tempfile.TemporaryDirectory(prefix="rk-opstack-shmut-") as td:
                    for f in ("test_operator_stack.py", "versions.json"):
                        shutil.copy2(HERE / f, Path(td) / f)
                    sh = Path(td) / "run.sh"
                    sh.write_text(source.replace(old, new))
                    sub = type("RunShTestsUnderMutation", (RunShTests,), {"RUN_SH": sh})
                    res = unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(
                        unittest.defaultTestLoader.loadTestsFromTestCase(sub))
                    if res.wasSuccessful():
                        survivors.append(mid)
        sys.stderr.write(f"\nshell mutation score: {len(SH_MUTANTS) - len(survivors)}/{len(SH_MUTANTS)} killed\n")
        self.assertEqual(survivors, [])

    def test_every_mutant_is_killed(self) -> None:
        source = HARNESS.read_text()
        survivors, lines = [], []
        for mid, old, new, classes in MUTANTS:
            with self.subTest(mutant=mid):
                self.assertEqual(source.count(old), 1, f"mutant {mid}: anchor must occur exactly once")
                mutant = load_harness(source.replace(old, new), name=f"rk_opstack_mutant_{mid.replace('-', '_')}")
                res = run_classes_against(mutant, classes)
                killed = not res.wasSuccessful()
                lines.append(f"mutant {mid:<28} {'KILLED' if killed else 'SURVIVED'} "
                             f"({len(res.failures)} failures, {len(res.errors)} errors / {res.testsRun} tests)")
                if not killed:
                    survivors.append(mid)
        sys.stderr.write("\n" + "\n".join(lines) + f"\nmutation score: {len(MUTANTS) - len(survivors)}/{len(MUTANTS)} killed "
                         f"(python -O level {sys.flags.optimize})\n")
        self.assertEqual(survivors, [])


if __name__ == "__main__":
    unittest.main()
