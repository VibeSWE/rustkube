#!/usr/bin/env python3
"""RustKube Phase-3 `test-homelab-operator-stack` public-operator harness.

Installs pinned, checksum-verified PUBLIC upstream operator Helm charts
(`versions.json`: cert-manager, KEDA, external-secrets) onto a staging
cluster reached through `--kubeconfig`, and qualifies each one end to end:

  1. every operator CRD (the COMPLETE pinned chart inventory) reaches
     `Established=True` / `NamesAccepted=True`; every webhook configuration
     has a CA bundle and Ready endpoints behind its Service; every aggregated
     APIService is `Available=True` and its discovery document is served;
     every operator Deployment is Available, and the admission webhook
     really rejects an object that passes CRD schema/CEL validation (a
     webhook-only rule, e.g. KEDA's duplicate `scaleTargetRef`).
  2. real reconciliation with synthetic, public-only inputs
     (`example.invalid` / `cluster.local` names, a random per-run token):
       * cert-manager: a self-signed `Issuer` + `Certificate` become
         `Ready=True` and the run's own target `kubernetes.io/tls` Secret
         (created empty by the run before the Certificate, same UID after
         issuance) holds a valid X.509 certificate for the requested CN /
         DNS SANs;
       * KEDA: a `ScaledObject` (kubernetes-workload trigger) becomes
         Ready/Active, KEDA owns an `External`-metric HPA, the
         `external.metrics.k8s.io` API serves the metric, and the target
         Deployment scales to the expected replica count;
       * external-secrets: a `fake`-provider `SecretStore` +
         `ExternalSecret` become Ready and the owned target Secret carries
         the exact synthetic value (compared in constant time, never
         reported).
  3. ownership-scoped teardown: custom resources first (while operators
     still run, so finalizers drain), a drained check, then a UID-guarded
     uninstall in reverse install order: only a release whose install
     completed a creation-UID snapshot of EVERY manifest object (matched by
     apiVersion group + kind + namespace + name) is removed, object by
     object with `DeleteOptions.preconditions.uid`, and only then is the
     Helm release record deleted by UID (never `helm uninstall`, which
     deletes by name).  Then cluster-scoped objects with a recorded UID,
     then each namespace this run created: scanned across EVERY namespaced
     API resource IMMEDIATELY before its own deletion, its verified
     run-owned objects deleted by UID first (pinned runtime objects also by
     the resourceVersion observed with their provenance), re-scanned
     (settled by watching EVERY type concurrently -- each at the group
     version that serves it -- from a revision read before its first LIST,
     so a write made while the scan ran is seen), and only deleted if
     nothing unverified remains.  Every CRD DELETE is preceded by a fresh
     cluster-wide scan of that CRD's instances, and the complete
     release-record inventory must equal the one recorded at install before
     the first release-object DELETE.  Any
     failed safety check preserves the operator / namespaces it guards.

Safety invariants:
  * the source kubeconfig is parsed (duplicate keys, `proxy-url`,
    `tls-server-name`, impersonation, exec/auth-provider plugins and token
    files are refused) BEFORE kubectl reads it; every helm/kubectl call then
    uses a validated single-context snapshot pinned (mode 0600) inside a
    private `0700` run directory, children run with every `HELM_*`,
    `KUBE*` and `*PROXY*` override stripped from their environment, and the
    cluster identity (server + kube-system UID + snapshot digest) is
    re-verified before EVERY create/delete and every teardown step;
  * run-owned objects are written create-only (POST) and deleted only with
    the exact creation UID as a precondition; every create intent (exact
    kind/namespace/name) is recorded BEFORE its POST and only those exact
    identities are ever adopted (by the per-run token) afterwards; the
    Certificate's target Secret is one of them (the run POSTs it before the
    Certificate; cert-manager's markers are never provenance); a Secret the
    run did not POST is deleted only with positive operator provenance (the
    pinned `RUNTIME_SECRET_PROVENANCE` markers + creating Deployment, with
    the observed resourceVersion as DELETE precondition), never by name and
    age alone;
  * subprocesses run in their own process group; the leader is never
    reaped (`waitid(WNOWAIT)`) until its group has no live member, so the
    pgid can never be reused while it is signalled, and an unconfirmed
    reap stays registered and fails the run;
  * TLS keys, staged verified chart bytes and Helm values live only in the
    private run directory (exclusive `O_CREAT|O_EXCL|O_NOFOLLOW` files),
    removed through pinned descriptors (mount-ID and `st_nlink` checked);
  * every invocation (usage errors, missing tools and preflight failures
    included) publishes exactly one atomic report whose verdict agrees with
    the exit status, committed with SIGINT/SIGTERM blocked so a PASS is
    never exposed for an interrupted run; Helm/kubectl stderr only ever
    surfaces as a structured category.

Everything is isolated in `rk-opstack-<run-id>` namespaces.  The target's
`/version` must identify RustKube (`compiler == "rustc"` and `gitCommit ==
"rustkube"`) unless `--allow-control` is given; a control run (or any run
with a partial `--operators` list) reports `counts_for_gate: false`.

The JSON report (`--report-out`) is scrubbed (URLs, IP addresses, private
host names, every secret value the run handled) and then re-verified; a
report that would still disclose anything is replaced by a failure stub.

Collection (cluster I/O) and evaluation (pure functions over evidence
dicts) are separate so `test_unit.py` can qualify every verdict offline.
The harness never relies on `assert` (it runs identically under -O / -OO).
"""

from __future__ import annotations

import argparse
import base64
import binascii
import calendar
import copy
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import selectors
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterable

GATE = "test-homelab-operator-stack"
REPORT_SCHEMA = 1
NS_PREFIX = "rk-opstack-"
RUN_LABEL = "rustkube.dev/opstack-run"
RUN_TOKEN_LABEL = "rustkube.dev/opstack-token"
MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
MANAGED_BY = "rk-opstack"
HELM_RELEASE_NS_ANNOTATION = "meta.helm.sh/release-namespace"
HELM_RELEASE_NAME_ANNOTATION = "meta.helm.sh/release-name"
RUN_ID_RE = re.compile(r"^[a-z0-9]{4,12}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_CHART_HOSTS = frozenset({"charts.jetstack.io", "kedacore.github.io", "github.com"})
SYNTHETIC_DOMAIN = "example.invalid"
# Minimum soak window that covers the graph exit criterion "all operator pods
# healthy for 24h" (2026-12-07 decision: every soak clock is 24 h, as in
# tools/shadow-soak); a longer --soak-seconds still covers it.
SOAK_FLOOR_S = 24 * 3600
# Largest credited gap between consecutive healthy soak samples (start and end
# of the window included).  A soak with a larger gap observed nothing for that
# span, so it can never earn a "healthy for N days" verdict.
SOAK_MAX_SAMPLE_GAP_S = 900
DEFAULT_VERSIONS_PATH = Path(__file__).resolve().parent / "versions.json"

CLUSTER_KIND_API: dict[str, tuple[str, str]] = {
    "namespace": ("v1", "namespaces"),
    "crd": ("apiextensions.k8s.io/v1", "customresourcedefinitions"),
    "validatingwebhookconfiguration": ("admissionregistration.k8s.io/v1", "validatingwebhookconfigurations"),
    "mutatingwebhookconfiguration": ("admissionregistration.k8s.io/v1", "mutatingwebhookconfigurations"),
    "apiservice": ("apiregistration.k8s.io/v1", "apiservices"),
    "clusterrole": ("rbac.authorization.k8s.io/v1", "clusterroles"),
    "clusterrolebinding": ("rbac.authorization.k8s.io/v1", "clusterrolebindings"),
}
# Deletion order: APIService first (prevents dangling aggregated discovery), CRDs last.
CLUSTER_CLEANUP_KINDS: tuple[str, ...] = (
    "apiservice",
    "validatingwebhookconfiguration",
    "mutatingwebhookconfiguration",
    "clusterrolebinding",
    "clusterrole",
    "crd",
)
# Objects the API server itself creates in every namespace.
_SYSTEM_DEFAULT_NS_OBJECTS: frozenset[tuple[str, str]] = frozenset({
    ("serviceaccounts", "default"),
    ("configmaps", "kube-root-ca.crt"),
})
# Event records describe objects inside the namespace they live in; they are
# scanned but never block deletion (they carry no workload state).
_TRANSIENT_NS_RESOURCES: frozenset[str] = frozenset({"events", "events.events.k8s.io"})

# (API group, kind) -> (kubectl resource, URL plural, cluster_scoped) for every
# object a pinned release manifest may contain.  Lookups use BOTH the group of
# the manifest's apiVersion and its kind (a `Secret` of another API group is
# never mistaken for a core Secret); anything outside this table fails closed.
MANIFEST_KIND_RESOURCE: dict[tuple[str, str], tuple[str, str, bool]] = {
    ("apiextensions.k8s.io", "CustomResourceDefinition"): ("customresourcedefinitions.apiextensions.k8s.io", "customresourcedefinitions", True),
    ("admissionregistration.k8s.io", "ValidatingWebhookConfiguration"): (
        "validatingwebhookconfigurations.admissionregistration.k8s.io", "validatingwebhookconfigurations", True),
    ("admissionregistration.k8s.io", "MutatingWebhookConfiguration"): (
        "mutatingwebhookconfigurations.admissionregistration.k8s.io", "mutatingwebhookconfigurations", True),
    ("apiregistration.k8s.io", "APIService"): ("apiservices.apiregistration.k8s.io", "apiservices", True),
    ("rbac.authorization.k8s.io", "ClusterRole"): ("clusterroles.rbac.authorization.k8s.io", "clusterroles", True),
    ("rbac.authorization.k8s.io", "ClusterRoleBinding"): ("clusterrolebindings.rbac.authorization.k8s.io", "clusterrolebindings", True),
    ("rbac.authorization.k8s.io", "Role"): ("roles.rbac.authorization.k8s.io", "roles", False),
    ("rbac.authorization.k8s.io", "RoleBinding"): ("rolebindings.rbac.authorization.k8s.io", "rolebindings", False),
    ("", "ServiceAccount"): ("serviceaccounts", "serviceaccounts", False),
    ("", "Secret"): ("secrets", "secrets", False),
    ("", "ConfigMap"): ("configmaps", "configmaps", False),
    ("", "Service"): ("services", "services", False),
    ("apps", "Deployment"): ("deployments.apps", "deployments", False),
    ("batch", "Job"): ("jobs.batch", "jobs", False),
    ("policy", "PodDisruptionBudget"): ("poddisruptionbudgets.policy", "poddisruptionbudgets", False),
    ("networking.k8s.io", "NetworkPolicy"): ("networkpolicies.networking.k8s.io", "networkpolicies", False),
}
# Deletion order of release objects in the UID-guarded uninstall: aggregated
# APIs and admission webhooks first, workloads next, RBAC late, CRDs last.
_UNINSTALL_KIND_ORDER: dict[str, int] = {
    "APIService": 0, "ValidatingWebhookConfiguration": 1, "MutatingWebhookConfiguration": 1,
    "Deployment": 2, "Job": 2, "Service": 3, "PodDisruptionBudget": 4, "NetworkPolicy": 4,
    "ConfigMap": 5, "Secret": 5, "ServiceAccount": 6, "RoleBinding": 7, "ClusterRoleBinding": 7,
    "Role": 8, "ClusterRole": 8, "CustomResourceDefinition": 9,
}
# Values placeholder replaced by the run's operator namespace when rendering
# Helm values (e.g. cert-manager's leader-election namespace).
OPERATOR_NS_PLACEHOLDER = "@operator-namespace@"
# cert-manager v1.21 leader-election Leases; the chart default namespace is
# kube-system, so versions.json pins them into the run's operator namespace and
# teardown verifies none was created in kube-system.
CM_LEADER_LEASES: tuple[str, ...] = ("cert-manager-controller", "cert-manager-cainjector-leader-election")
HELM_RELEASE_SECRET_TYPE = "helm.sh/release.v1"
_HELM_RELEASE_RECORD_RE = re.compile(r"sh\.helm\.release\.v1\.([a-z0-9][a-z0-9-]*)\.v[1-9][0-9]*")


def api_group(api_version: str) -> str:
    """`apps/v1` -> `apps`; `v1` -> `` (core)."""
    return api_version.rsplit("/", 1)[0] if "/" in (api_version or "") else ""


def resource_group(resource: str) -> str:
    """`deployments.apps` -> `apps`; `secrets` -> `` (core)."""
    return resource.split(".", 1)[1] if "." in resource else ""


_K8S_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def k8s_time(value: Any) -> float | None:
    """Parse an RFC 3339 `metadata.creationTimestamp`; None when malformed."""
    if not isinstance(value, str) or not _K8S_TIME_RE.fullmatch(value):
        return None
    try:
        return float(calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")))
    except ValueError:
        return None


def created_at_or_after(obj: dict[str, Any] | None, floor: float | None) -> bool:
    """True only if the object's server-side creationTimestamp is >= `floor`
    (fails closed when either side is missing or malformed)."""
    ts = k8s_time(((obj or {}).get("metadata") or {}).get("creationTimestamp"))
    return ts is not None and floor is not None and ts >= floor


def controller_ref(obj: dict[str, Any] | None) -> dict[str, Any] | None:
    for r in ((obj or {}).get("metadata") or {}).get("ownerReferences") or []:
        if isinstance(r, dict) and r.get("controller") is True:
            return r
    return None

# Synthetic workload object names (all in the per-run workload namespace).
CM_ISSUER = "rk-opstack-selfsigned"
CM_CERT = "rk-opstack-cert"
CM_SECRET = "rk-opstack-cert-tls"
CM_CN = "rk-opstack." + SYNTHETIC_DOMAIN
KEDA_TARGET = "rk-opstack-scaled"
KEDA_LOAD = "rk-opstack-load"
KEDA_SO = "rk-opstack-so"
KEDA_LOAD_PODS = 3
KEDA_MIN = 1
KEDA_MAX = 5
ESO_STORE = "rk-opstack-fake-store"
ESO_ES = "rk-opstack-es"
ESO_TARGET = "rk-opstack-es-target"
ESO_REMOTE_KEY = "rk-opstack/synthetic"
ESO_SECRET_KEY = "token"

# Positive provenance: a Secret is NEVER adopted for deletion by its name,
# age or content.  cert-manager UPDATES an existing target Secret in place
# (same UID) and writes its certificate-name / issuer-name annotations on
# whatever Secret holds the name, so those markers can never prove who
# created it.  The run therefore creates the Certificate's target Secret
# ITSELF (create-only POST, an empty `kubernetes.io/tls` Secret, BEFORE the
# Certificate exists) and records the creation UID the API server returned:
# that UID is the Secret's only deletion provenance.  A same-name Secret that
# pre-exists the POST (AlreadyExists) is never adopted, and one substituted
# later carries another UID: both stay foreign and keep the namespace.  The
# markers below only serve as gate EVIDENCE that cert-manager issued into
# the run's own Secret.
TLS_SECRET_TYPE = "kubernetes.io/tls"
CM_CERT_NAME_ANNOTATION = "cert-manager.io/certificate-name"
CM_ISSUER_NAME_ANNOTATION = "cert-manager.io/issuer-name"
# The run-created target Secret carries this run-owned finalizer from its very
# creation (BEFORE the Certificate exists): while it is set, an external
# DELETE only marks the Secret Terminating (same UID), so no same-named
# foreign Secret can be created (409 AlreadyExists) for cert-manager to
# issue into.  Teardown removes it only after the run's Certificate is gone
# (JSON patch guarded by `test` ops on uid + resourceVersion), then DELETEs
# the Secret by its creation UID.
CM_SECRET_FINALIZER = "rk-opstack.rustkube.io/secret-guard"
# Every runtime Secret an operator creates inside its own namespace
# (`runtime_namespace_objects` "secrets/<name>"): the release Deployment
# whose controller creates it (the Secret must not predate it) and the exact
# markers that controller writes on it:
#   * cert-manager-webhook-ca: the webhook's dynamic serving CA authority
#     (`--dynamic-serving-ca-secret-name`) marks its CA Secret
#     `cert-manager.io/allow-direct-injection: "true"` for the cainjector;
#   * kedaorg-certs: KEDA's operator certificate manager
#     (`--cert-secret-name`) creates it labelled `app.kubernetes.io/name:
#     keda-operator`.
# A same-name Secret lacking a marker, predating its creator, or carrying any
# ownerReference outside the run's verified objects is foreign: preserved.
RUNTIME_SECRET_PROVENANCE: dict[str, dict[str, Any]] = {
    "cert-manager-webhook-ca": {"creator": "cert-manager-webhook",
                                "annotations": {"cert-manager.io/allow-direct-injection": "true"}, "labels": {}},
    "kedaorg-certs": {"creator": "keda-operator", "annotations": {},
                      "labels": {"app.kubernetes.io/name": "keda-operator"}},
}


def runtime_secret_markers_ok(name: str, obj: dict[str, Any] | None) -> bool:
    """True only if `obj` carries EVERY pinned provenance marker for the
    runtime Secret `name` (unknown names never qualify)."""
    want = RUNTIME_SECRET_PROVENANCE.get(name)
    if want is None or not isinstance(obj, dict):
        return False
    md = obj.get("metadata") or {}
    ann, labels = md.get("annotations") or {}, md.get("labels") or {}
    if not want["annotations"] and not want["labels"]:
        return False
    return (all(ann.get(k) == v for k, v in want["annotations"].items())
            and all(labels.get(k) == v for k, v in want["labels"].items()))


def cm_issued_secret_ok(obj: dict[str, Any] | None, cert_uid: str) -> bool:
    """Gate evidence (never deletion provenance) that cert-manager issued into
    `obj` for the run's Certificate (creation UID `cert_uid`): type
    `kubernetes.io/tls`, certificate-name and issuer-name annotations naming
    the run's Certificate / Issuer, and no ownerReference other than that
    Certificate."""
    if not isinstance(obj, dict) or not cert_uid:
        return False
    md = obj.get("metadata") or {}
    ann = md.get("annotations") or {}
    refs = md.get("ownerReferences") or []
    return (obj.get("type") == TLS_SECRET_TYPE
            and ann.get(CM_CERT_NAME_ANNOTATION) == CM_CERT
            and ann.get(CM_ISSUER_NAME_ANNOTATION) == CM_ISSUER
            and isinstance(refs, list)
            and all(isinstance(r, dict) and r.get("uid") == cert_uid for r in refs))

EXIT_CRITERIA = (
    "Tailscale proxy reaches a ClusterIP Service",
    "KEDA ScaledObject scales via external metrics",
    "all operator pods healthy for 24h",
)


class HarnessError(Exception):
    """Fatal configuration / preflight error (exit code 2)."""


class GateSignal(BaseException):
    """SIGINT / SIGTERM: a BaseException so per-check `except Exception`
    blocks cannot swallow it; teardown still runs from `finally`."""

    def __init__(self, signum: int) -> None:
        super().__init__(signum)
        self.signum = signum


class UsageError(Exception):
    """Command-line usage error (exit code 2, still publishes a FAIL report)."""


class SignalGate:
    """SIGINT/SIGTERM bookkeeping shared by `main` and `subprocess_runner`.

    Outside a deferred section the first signal raises `GateSignal` (so the
    run phase unwinds into teardown).  Inside `defer()` (process spawn +
    registration, process-group teardown) or once `final` is set (cluster
    teardown and report publication) signals are only recorded; a signal
    recorded during a deferred spawn is re-raised by `release_pending()` once
    the child is registered, so its process group is always reaped."""

    def __init__(self) -> None:
        self.received: list[int] = []
        self.defer_depth = 0
        self.final = False
        self.raised = False

    def reset(self) -> None:
        self.__init__()  # type: ignore[misc]

    def handler(self, signum: int, _frame: Any) -> None:
        self.received.append(int(signum))
        if self.defer_depth == 0 and not self.final and not self.raised:
            self.raised = True
            raise GateSignal(int(signum))

    def release_pending(self) -> None:
        if self.received and self.defer_depth == 0 and not self.final and not self.raised:
            self.raised = True
            raise GateSignal(self.received[0])

    def defer(self) -> "_Deferred":
        return _Deferred(self)


class _Deferred:
    # The depth counter is shared by the concurrent settle watches' worker
    # threads (each spawns its kubectl under `defer()`): updates are locked.
    _LOCK = threading.Lock()

    def __init__(self, gate: SignalGate) -> None:
        self.gate = gate

    def __enter__(self) -> None:
        with self._LOCK:
            self.gate.defer_depth += 1

    def __exit__(self, *_exc: Any) -> bool:
        with self._LOCK:
            self.gate.defer_depth -= 1
        return False


SIGNAL_GATE = SignalGate()


# --------------------------------------------------------------------------
# Redaction: nothing secret, no addresses, no private host names.
# --------------------------------------------------------------------------

_URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'<>]+")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}(?![0-9A-Za-z:])"
    r"|(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4})*)?(?![0-9A-Za-z:])"
)
_PRIVATE_HOST_RE = re.compile(
    r"\b(?:[A-Za-z0-9-]+\.)+(?:local|lan|home|internal|localdomain|ts\.net|tailnet)\b", re.IGNORECASE
)
_ALLOWED_HOST_SUFFIXES = ("cluster.local", "svc.cluster.local")


class SecretLedger:
    """Every sensitive string the run touched (plus encodings of it)."""

    def __init__(self) -> None:
        self._values: set[str] = set()

    def add(self, value: str | bytes | None) -> None:
        if value is None:
            return
        raw = value.encode() if isinstance(value, str) else bytes(value)
        if len(raw) < 6:
            return
        text = raw.decode("utf-8", "replace")
        variants = {text, base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode()}
        for line in text.splitlines():
            if len(line.strip()) >= 16 and "-----" not in line:
                variants.add(line.strip())
        for v in variants:
            if len(v) >= 6:
                self._values.add(v)

    def values(self) -> list[str]:
        return sorted(self._values, key=len, reverse=True)

    def __len__(self) -> int:
        return len(self._values)


def _host_sub(m: re.Match[str]) -> str:
    host = m.group(0).lower()
    if host.endswith(_ALLOWED_HOST_SUFFIXES):
        return m.group(0)
    return "<host>"


def scrub_text(text: str, ledger: SecretLedger | None = None) -> str:
    if not isinstance(text, str):
        return text
    out = text
    if ledger is not None:
        for v in ledger.values():
            out = out.replace(v, "<redacted>")
    out = _URL_RE.sub("<url>", out)
    out = _IPV6_RE.sub("<ip>", out)
    out = _IPV4_RE.sub("<ip>", out)
    out = _PRIVATE_HOST_RE.sub(_host_sub, out)
    return out


_SECRET_KEYS = frozenset({"data", "stringData", "tls.key", "token", "kubeconfig", "password", "value"})


def redact_report(obj: Any, ledger: SecretLedger) -> Any:
    """Deep-copy `obj`, dropping secret-bearing keys and scrubbing strings."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in _SECRET_KEYS:
                out[k] = "<redacted>"
                continue
            out[scrub_text(str(k), ledger)] = redact_report(v, ledger)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact_report(v, ledger) for v in obj]
    if isinstance(obj, str):
        return scrub_text(obj, ledger)
    return obj


def find_disclosures(report_text: str, ledger: SecretLedger) -> list[str]:
    """Return the classes of sensitive material still present in a report."""
    found = []
    for v in ledger.values():
        if v in report_text:
            found.append("secret-value")
            break
    if _URL_RE.search(report_text):
        found.append("url")
    if _IPV4_RE.search(report_text) or _IPV6_RE.search(report_text):
        found.append("ip-address")
    for m in _PRIVATE_HOST_RE.finditer(report_text):
        if not m.group(0).lower().endswith(_ALLOWED_HOST_SUFFIXES):
            found.append("private-host")
            break
    if "PRIVATE KEY-----" in report_text:
        found.append("private-key-pem")
    return found


def finalize_report(report: dict[str, Any], ledger: SecretLedger) -> dict[str, Any]:
    clean = redact_report(report, ledger)
    leaks = find_disclosures(json.dumps(clean, sort_keys=True), ledger)
    if leaks:
        return {
            "schema": REPORT_SCHEMA,
            "gate": GATE,
            "ok": False,
            "counts_for_gate": False,
            "counts_for_gate_reasons": ["report withheld: redaction self-check found " + ",".join(sorted(set(leaks)))],
        }
    clean["redaction"] = {"ledger_entries": len(ledger), "self_check": "clean"}
    return clean


# --------------------------------------------------------------------------
# versions.json
# --------------------------------------------------------------------------


def scan_public_only(obj: Any, path: str = "$") -> list[str]:
    """Flag anything in pinned config that is not public upstream data."""
    problems: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            problems += scan_public_only(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            problems += scan_public_only(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        if _IPV4_RE.search(obj) or _IPV6_RE.search(obj):
            problems.append(f"{path}: contains an IP address")
        for m in _PRIVATE_HOST_RE.finditer(obj):
            if not m.group(0).lower().endswith(_ALLOWED_HOST_SUFFIXES):
                problems.append(f"{path}: contains a private host name")
        if _URL_RE.search(obj):
            host = urllib.parse.urlsplit(obj).hostname or ""
            if not obj.startswith("https://") or host not in ALLOWED_CHART_HOSTS:
                problems.append(f"{path}: URL is not https on an allow-listed public chart host")
    return problems


_REQUIRED_OP_KEYS = (
    "name", "short", "release", "chart", "values", "images", "crds", "deployments",
    "validating_webhooks", "mutating_webhooks", "apiservices", "custom_resources",
    "runtime_namespace_objects", "webhook_probe_needle",
)
_RUNTIME_OBJECT_RE = re.compile(r"^[a-z0-9]+(?:\.[a-z0-9-]+)*/[a-z0-9][a-z0-9.:-]*$")
KNOWN_OPERATORS = ("cert-manager", "keda", "external-secrets")
REQUIRED_GATE_OPERATORS = KNOWN_OPERATORS


def validate_versions(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["versions.json: top level must be an object"]
    if doc.get("schema") != 1:
        errs.append("versions.json: schema must be 1")
    if doc.get("gate") != GATE:
        errs.append(f"versions.json: gate must be {GATE!r}")
    ops = doc.get("operators")
    if not isinstance(ops, list) or not ops:
        return errs + ["versions.json: operators must be a non-empty list"]
    seen: set[str] = set()
    shorts: set[str] = set()
    for i, op in enumerate(ops):
        where = f"operators[{i}]"
        if not isinstance(op, dict):
            errs.append(f"{where}: must be an object")
            continue
        missing = [k for k in _REQUIRED_OP_KEYS if k not in op]
        if missing:
            errs.append(f"{where}: missing {missing}")
            continue
        name = op["name"]
        if name not in KNOWN_OPERATORS:
            errs.append(f"{where}: unknown operator {name!r} (no reconciliation verifier)")
        if name in seen:
            errs.append(f"{where}: duplicate operator {name!r}")
        seen.add(name)
        if not re.fullmatch(r"[a-z]{2,5}", str(op["short"])) or op["short"] in shorts:
            errs.append(f"{where}: short must be a unique 2-5 letter id")
        shorts.add(op["short"])
        chart = op["chart"]
        if not isinstance(chart, dict):
            errs.append(f"{where}.chart: must be an object")
            continue
        if not SHA256_RE.fullmatch(str(chart.get("sha256", ""))):
            errs.append(f"{where}.chart.sha256: must be 64 lowercase hex chars")
        url = str(chart.get("url", ""))
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in ALLOWED_CHART_HOSTS:
            errs.append(f"{where}.chart.url: must be https on {sorted(ALLOWED_CHART_HOSTS)}")
        version = str(chart.get("version", ""))
        if not version or version not in url:
            errs.append(f"{where}.chart: url must embed the pinned version")
        for img in op["images"]:
            if ":" not in img.rsplit("/", 1)[-1] or img.endswith(":latest"):
                errs.append(f"{where}.images: {img!r} must carry a pinned tag")
        for key in ("crds", "deployments", "validating_webhooks", "mutating_webhooks", "apiservices", "custom_resources",
                    "runtime_namespace_objects"):
            if not isinstance(op[key], list) or not all(isinstance(x, str) and x for x in op[key]):
                errs.append(f"{where}.{key}: must be a list of names")
        for ro in op["runtime_namespace_objects"] if isinstance(op["runtime_namespace_objects"], list) else []:
            if not isinstance(ro, str) or not _RUNTIME_OBJECT_RE.fullmatch(ro):
                errs.append(f"{where}.runtime_namespace_objects: {ro!r} must be '<resource>/<name>'")
            elif ro.startswith("secrets/"):
                prov = RUNTIME_SECRET_PROVENANCE.get(ro.partition("/")[2])
                if prov is None or prov["creator"] not in (op["deployments"] if isinstance(op["deployments"], list) else []):
                    errs.append(f"{where}.runtime_namespace_objects: {ro!r} has no pinned operator provenance "
                                "(RUNTIME_SECRET_PROVENANCE marker + creating release Deployment)")
        if isinstance(op["crds"], list) and len(set(op["crds"])) != len(op["crds"]):
            errs.append(f"{where}.crds: duplicate CRD names")
        for cr in op["custom_resources"]:
            if cr not in op["crds"]:
                errs.append(f"{where}.custom_resources: {cr!r} is not one of the operator's CRDs")
        if not op["crds"] or not op["deployments"]:
            errs.append(f"{where}: crds and deployments must be non-empty")
        if name == "cert-manager":
            values = op["values"] if isinstance(op["values"], dict) else {}
            le_ns = ((values.get("global") or {}).get("leaderElection") or {}).get("namespace")
            if le_ns != OPERATOR_NS_PLACEHOLDER:
                errs.append(f"{where}.values: global.leaderElection.namespace must be {OPERATOR_NS_PLACEHOLDER!r} "
                            "(the chart default kube-system would put leader-election Leases outside the run)")
            ros = op["runtime_namespace_objects"] if isinstance(op["runtime_namespace_objects"], list) else []
            for lease in CM_LEADER_LEASES:
                if f"leases.coordination.k8s.io/{lease}" not in ros:
                    errs.append(f"{where}.runtime_namespace_objects: must pin leader-election Lease {lease!r}")
    errs += scan_public_only(doc)
    return errs


def render_values(values: Any, op_ns: str) -> Any:
    """Deep copy of pinned Helm values with every exact
    `OPERATOR_NS_PLACEHOLDER` string replaced by the run's operator namespace."""
    if isinstance(values, dict):
        return {k: render_values(v, op_ns) for k, v in values.items()}
    if isinstance(values, list):
        return [render_values(v, op_ns) for v in values]
    if values == OPERATOR_NS_PLACEHOLDER:
        return op_ns
    return values


def load_versions(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise HarnessError(f"cannot load versions file: {e}") from None
    errs = validate_versions(doc)
    if errs:
        raise HarnessError("invalid versions file: " + "; ".join(errs))
    return doc


def select_operators(configured: list[str], requested: str | None) -> list[str]:
    """`None` (flag absent) or `all` selects every configured operator; any
    other value must name at least one operator.  An explicitly empty
    selection (`''`, `','`, `' , '`) is a usage error, never a no-op success."""
    if requested is None or requested.strip() == "all":
        return list(configured)
    wanted = [x.strip() for x in requested.split(",") if x.strip()]
    if not wanted:
        raise HarnessError("--operators selected no operators (an explicitly empty selection is refused)")
    unknown = [w for w in wanted if w not in configured]
    if unknown:
        raise HarnessError(f"unknown --operators {unknown}; configured: {configured}")
    if len(set(wanted)) != len(wanted):
        raise HarnessError("duplicate entries in --operators")
    # Keep the pinned install order regardless of CLI order.
    return [c for c in configured if c in wanted]


# --------------------------------------------------------------------------
# Identity
# --------------------------------------------------------------------------


def check_identity(version_doc: Any, allow_control: bool) -> dict[str, Any]:
    doc = version_doc if isinstance(version_doc, dict) else {}
    ident = {k: str(doc.get(k, "")) for k in ("gitVersion", "gitCommit", "compiler", "platform")}
    is_rk = doc.get("compiler") == "rustc" and doc.get("gitCommit") == "rustkube"
    out = {"version": ident, "is_rustkube": is_rk, "allow_control": bool(allow_control), "proceed": True, "error": ""}
    if not is_rk and not allow_control:
        out["proceed"] = False
        out["error"] = (
            "target /version does not identify RustKube (need compiler=rustc, gitCommit=rustkube); "
            "pass --allow-control for a non-counting control run"
        )
    return out


# --------------------------------------------------------------------------
# Run ids / namespaces / ownership
# --------------------------------------------------------------------------


def make_run_id() -> str:
    return secrets.token_hex(4)


def validate_run_id(run_id: str) -> str:
    if not RUN_ID_RE.fullmatch(run_id or ""):
        raise HarnessError("--run-id must match [a-z0-9]{4,12}")
    return run_id


def workload_namespace(run_id: str) -> str:
    return NS_PREFIX + run_id


def operator_namespace(run_id: str, spec: dict[str, Any]) -> str:
    return f"{NS_PREFIX}{run_id}-{spec['short']}"


def make_run_token() -> str:
    return secrets.token_hex(8)


def run_labels(run_id: str, run_token: str = "") -> dict[str, str]:
    labels = {RUN_LABEL: run_id, MANAGED_BY_LABEL: MANAGED_BY}
    if run_token:
        labels[RUN_TOKEN_LABEL] = run_token
    return labels


def owned_by_run(
    obj: dict[str, Any] | None,
    run_id: str,
    op_ns: str,
    release_name: str = "",
    run_token: str = "",
) -> bool:
    """An object is owned by this run only if:
    - For Helm-annotated objects: BOTH `meta.helm.sh/release-namespace` matches
      `op_ns` (which is scoped to `run_id`) AND `meta.helm.sh/release-name`
      matches the exact expected `release_name` (and if `RUN_TOKEN_LABEL` is
      present it also matches `run_token`), OR
    - For harness-labelled objects: `RUN_LABEL == run_id`, `MANAGED_BY_LABEL ==
      MANAGED_BY`, AND `RUN_TOKEN_LABEL == run_token` (requiring a non-empty
      `run_token`)."""
    if not isinstance(obj, dict) or not run_id:
        return False
    md = obj.get("metadata") or {}
    ann = md.get("annotations") or {}
    labels = md.get("labels") or {}
    if HELM_RELEASE_NS_ANNOTATION in ann or HELM_RELEASE_NAME_ANNOTATION in ann:
        if not release_name or not op_ns or not op_ns.startswith(NS_PREFIX + run_id + "-"):
            return False
        if RUN_TOKEN_LABEL in labels and (not run_token or labels.get(RUN_TOKEN_LABEL) != run_token):
            return False
        return (
            ann.get(HELM_RELEASE_NS_ANNOTATION) == op_ns
            and ann.get(HELM_RELEASE_NAME_ANNOTATION) == release_name
        )
    if not run_token:
        return False
    return (
        labels.get(RUN_LABEL) == run_id
        and labels.get(MANAGED_BY_LABEL) == MANAGED_BY
        and labels.get(RUN_TOKEN_LABEL) == run_token
    )


def namespace_owned(obj: dict[str, Any] | None, run_id: str, run_token: str = "") -> bool:
    if not isinstance(obj, dict) or not run_id or not run_token:
        return False
    md = obj.get("metadata") or {}
    labels = md.get("labels") or {}
    name = md.get("name", "")
    return (
        labels.get(RUN_LABEL) == run_id
        and labels.get(MANAGED_BY_LABEL) == MANAGED_BY
        and labels.get(RUN_TOKEN_LABEL) == run_token
        and (name == NS_PREFIX + run_id or name.startswith(NS_PREFIX + run_id + "-"))
    )


def namespace_manifest(name: str, run_id: str, run_token: str = "") -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": run_labels(run_id, run_token)}}


def raw_object_path(api_version: str, plural: str, name: str, namespace: str = "") -> str:
    prefix = f"/apis/{api_version}" if "/" in api_version else f"/api/{api_version}"
    qname = urllib.parse.quote(name, safe="")
    if namespace:
        qns = urllib.parse.quote(namespace, safe="")
        return f"{prefix}/namespaces/{qns}/{plural}/{qname}"
    return f"{prefix}/{plural}/{qname}"


# --------------------------------------------------------------------------
# Synthetic workloads (public-only names)
# --------------------------------------------------------------------------

_RESTRICTED_POD_SC = {"runAsNonRoot": True, "runAsUser": 65535, "seccompProfile": {"type": "RuntimeDefault"}}
_RESTRICTED_CTR_SC = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": True}


def _meta(name: str, ns: str, run_id: str, run_token: str = "") -> dict[str, Any]:
    return {"name": name, "namespace": ns, "labels": run_labels(run_id, run_token)}


def _pause_deployment(name: str, ns: str, run_id: str, replicas: int, image: str, pod_labels: dict[str, str], run_token: str = "") -> dict[str, Any]:
    labels = dict(pod_labels)
    labels["app.kubernetes.io/name"] = name
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": _meta(name, ns, run_id, run_token),
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app.kubernetes.io/name": name}},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "automountServiceAccountToken": False,
                    "terminationGracePeriodSeconds": 1,
                    "securityContext": _RESTRICTED_POD_SC,
                    "containers": [{
                        "name": "pause",
                        "image": image,
                        "securityContext": _RESTRICTED_CTR_SC,
                        "resources": {"requests": {"cpu": "1m", "memory": "4Mi"}, "limits": {"memory": "16Mi"}},
                    }],
                },
            },
        },
    }


def cm_dns_names(ns: str) -> list[str]:
    return [CM_CN, f"rk-opstack-svc.{ns}.svc.cluster.local"]


def cm_target_secret_manifest(ns: str, run_id: str, run_token: str = "") -> dict[str, Any]:
    """The Certificate's target Secret, created by the run BEFORE the
    Certificate (its creation UID is the Secret's only deletion provenance):
    an empty `kubernetes.io/tls` Secret that cert-manager's issuing
    controller then fills in place (same UID).  It carries the run's
    `CM_SECRET_FINALIZER` from creation, so it cannot be deleted and
    replaced by a same-named foreign Secret while the Certificate exists."""
    md = _meta(CM_SECRET, ns, run_id, run_token)
    md["finalizers"] = [CM_SECRET_FINALIZER]
    return {"apiVersion": "v1", "kind": "Secret", "metadata": md,
            "type": TLS_SECRET_TYPE, "data": {"tls.crt": "", "tls.key": ""}}


def workload_manifests(op: str, ns: str, run_id: str, image: str, token: str | None = None, run_token: str = "") -> list[dict[str, Any]]:
    if op == "cert-manager":
        return [
            cm_target_secret_manifest(ns, run_id, run_token),
            {"apiVersion": "cert-manager.io/v1", "kind": "Issuer", "metadata": _meta(CM_ISSUER, ns, run_id, run_token), "spec": {"selfSigned": {}}},
            {
                "apiVersion": "cert-manager.io/v1",
                "kind": "Certificate",
                "metadata": _meta(CM_CERT, ns, run_id, run_token),
                "spec": {
                    "secretName": CM_SECRET,
                    "commonName": CM_CN,
                    "dnsNames": cm_dns_names(ns),
                    "duration": "2160h",
                    "privateKey": {"algorithm": "ECDSA", "size": 256, "rotationPolicy": "Always"},
                    "issuerRef": {"name": CM_ISSUER, "kind": "Issuer", "group": "cert-manager.io"},
                },
            },
        ]
    if op == "keda":
        load_label = {"rk-opstack-load": run_id}
        return [
            _pause_deployment(KEDA_TARGET, ns, run_id, KEDA_MIN, image, {}, run_token),
            _pause_deployment(KEDA_LOAD, ns, run_id, KEDA_LOAD_PODS, image, load_label, run_token),
            {
                "apiVersion": "keda.sh/v1alpha1",
                "kind": "ScaledObject",
                "metadata": _meta(KEDA_SO, ns, run_id, run_token),
                "spec": {
                    "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": KEDA_TARGET},
                    "minReplicaCount": KEDA_MIN,
                    "maxReplicaCount": KEDA_MAX,
                    "pollingInterval": 5,
                    "cooldownPeriod": 30,
                    "triggers": [{"type": "kubernetes-workload", "metadata": {"podSelector": f"rk-opstack-load={run_id}", "value": "1"}}],
                },
            },
        ]
    if op == "external-secrets":
        if not token:
            raise HarnessError("external-secrets workload needs a synthetic token")
        return [
            {
                "apiVersion": "external-secrets.io/v1",
                "kind": "SecretStore",
                "metadata": _meta(ESO_STORE, ns, run_id, run_token),
                "spec": {"provider": {"fake": {"data": [{"key": ESO_REMOTE_KEY, "value": token}]}}},
            },
            {
                "apiVersion": "external-secrets.io/v1",
                "kind": "ExternalSecret",
                "metadata": _meta(ESO_ES, ns, run_id, run_token),
                "spec": {
                    "refreshInterval": "1h",
                    "secretStoreRef": {"name": ESO_STORE, "kind": "SecretStore"},
                    "target": {"name": ESO_TARGET, "creationPolicy": "Owner", "deletionPolicy": "Retain"},
                    "data": [{"secretKey": ESO_SECRET_KEY, "remoteRef": {"key": ESO_REMOTE_KEY}}],
                },
            },
        ]
    raise HarnessError(f"no synthetic workload for operator {op!r}")


def webhook_probe_manifest(op: str, ns: str, run_id: str, run_token: str = "") -> dict[str, Any]:
    """An object the operator's admission webhook (not the CRD schema) must reject.

    Every probe is valid against the pinned CRD's OpenAPI schema AND its CEL
    `x-kubernetes-validations`, so only the validating webhook can deny it:
      * cert-manager: RSA key size 1024 (webhook-only range check);
      * KEDA 2.21.1: the CRD's only CEL rule is `minReplicaCount <=
        maxReplicaCount` (the probe uses 1 <= 5); the webhook-only rule is a
        duplicate `scaleTargetRef` -- the probe targets the Deployment the
        run's own ScaledObject already manages, so it runs AFTER the
        workloads exist and KEDA denies it with "... is already managed by
        the ScaledObject|hpa ..." (validator order is a Go map, so either);
      * external-secrets: `deletionPolicy: Delete` with `creationPolicy:
        Merge` (webhook-only cross-field rule)."""
    if op == "cert-manager":
        return {
            "apiVersion": "cert-manager.io/v1",
            "kind": "Certificate",
            "metadata": _meta("rk-opstack-probe", ns, run_id, run_token),
            "spec": {
                "secretName": "rk-opstack-probe-tls",
                "commonName": CM_CN,
                "privateKey": {"algorithm": "RSA", "size": 1024},
                "issuerRef": {"name": CM_ISSUER, "kind": "Issuer"},
            },
        }
    if op == "keda":
        return {
            "apiVersion": "keda.sh/v1alpha1",
            "kind": "ScaledObject",
            "metadata": _meta("rk-opstack-probe", ns, run_id, run_token),
            "spec": {
                "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": KEDA_TARGET},
                "minReplicaCount": KEDA_MIN,
                "maxReplicaCount": KEDA_MAX,
                "triggers": [{"type": "kubernetes-workload", "metadata": {"podSelector": "rk-opstack-probe=none", "value": "1"}}],
            },
        }
    if op == "external-secrets":
        return {
            "apiVersion": "external-secrets.io/v1",
            "kind": "ExternalSecret",
            "metadata": _meta("rk-opstack-probe", ns, run_id, run_token),
            "spec": {
                "secretStoreRef": {"name": ESO_STORE, "kind": "SecretStore"},
                "target": {"name": "rk-opstack-probe", "creationPolicy": "Merge", "deletionPolicy": "Delete"},
                "data": [{"secretKey": "k", "remoteRef": {"key": ESO_REMOTE_KEY}}],
            },
        }
    raise HarnessError(f"no webhook probe for operator {op!r}")


# --------------------------------------------------------------------------
# Object summaries (evidence never carries Secret payloads or specs)
# --------------------------------------------------------------------------


def conditions(obj: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for c in ((obj or {}).get("status") or {}).get("conditions") or []:
        if isinstance(c, dict) and "type" in c:
            out[str(c["type"])] = str(c.get("status", ""))
    return out


def owner_refs(obj: dict[str, Any] | None) -> list[list[Any]]:
    refs = ((obj or {}).get("metadata") or {}).get("ownerReferences") or []
    return [[r.get("kind", ""), r.get("name", ""), bool(r.get("controller"))] for r in refs if isinstance(r, dict)]


def summarize_secret(obj: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(obj, dict):
        return {"present": False}
    md = obj.get("metadata") or {}
    ann = md.get("annotations") or {}
    return {
        "present": True,
        "type": obj.get("type", ""),
        "keys": sorted((obj.get("data") or {}).keys()),
        "annotations": {k: v for k, v in ann.items() if k.startswith("cert-manager.io/")},
        "owners": owner_refs(obj),
    }


def summarize_cr(obj: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(obj, dict):
        return {"present": False}
    md = obj.get("metadata") or {}
    return {"present": True, "conditions": conditions(obj), "finalizers": list(md.get("finalizers") or []), "deleting": bool(md.get("deletionTimestamp"))}


def summarize_webhook_config(
    obj: dict[str, Any] | None, run_id: str, op_ns: str, release_name: str = "", run_token: str = ""
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        return {"present": False}
    hooks = []
    for w in obj.get("webhooks") or []:
        cc = w.get("clientConfig") or {}
        svc = cc.get("service") or {}
        hooks.append({
            "name": w.get("name", ""),
            "service": f"{svc.get('namespace', '')}/{svc.get('name', '')}" if svc else "",
            "ca_bundle_len": len(cc.get("caBundle") or ""),
            "failure_policy": w.get("failurePolicy", ""),
        })
    return {"present": True, "owned": owned_by_run(obj, run_id, op_ns, release_name, run_token), "webhooks": hooks}


def summarize_apiservice(
    obj: dict[str, Any] | None, run_id: str, op_ns: str, release_name: str = "", run_token: str = ""
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        return {"present": False}
    svc = (obj.get("spec") or {}).get("service") or {}
    return {
        "present": True,
        "owned": owned_by_run(obj, run_id, op_ns, release_name, run_token),
        "conditions": conditions(obj),
        "service": f"{svc.get('namespace', '')}/{svc.get('name', '')}" if svc else "",
    }


def summarize_deployment(obj: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(obj, dict):
        return {"present": False}
    spec = obj.get("spec") or {}
    st = obj.get("status") or {}
    md = obj.get("metadata") or {}
    return {
        "present": True,
        "replicas": int(spec.get("replicas", 1) if spec.get("replicas") is not None else 1),
        "available": int(st.get("availableReplicas") or 0),
        "ready": int(st.get("readyReplicas") or 0),
        "observed_current": int(st.get("observedGeneration") or 0) >= int(md.get("generation") or 0),
        "conditions": conditions(obj),
    }


def ready_endpoint_count(slice_list: dict[str, Any] | None) -> int:
    n = 0
    for s in (slice_list or {}).get("items") or []:
        for ep in s.get("endpoints") or []:
            ready = (ep.get("conditions") or {}).get("ready")
            if ready is None or ready is True:
                n += len(ep.get("addresses") or [])
    return n


# --------------------------------------------------------------------------
# Private run directory (kubeconfig snapshot, TLS material, staged charts)
# --------------------------------------------------------------------------

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _fd_mount_id(fd: int) -> int:
    """Kernel mount ID of an open descriptor (`/proc/self/fdinfo/<fd>`).
    Unreadable -> HarnessError (callers fail closed)."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", "r", encoding="ascii") as f:
            for line in f:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        pass
    raise HarnessError("cannot read the mount ID of a private-directory descriptor; refusing to traverse it")


class PrivateDir:
    """A `0700` directory owned by this process, pinned by an
    `O_DIRECTORY | O_NOFOLLOW` descriptor (and its parent by another).  Files
    are created relative to that descriptor with `O_CREAT | O_EXCL |
    O_NOFOLLOW` (mode 0600), so nothing in it can be pre-planted, swapped for
    a symlink or read by another user, and `verify()` refuses to hand out
    paths if the directory was replaced.  `cleanup()` removes the tree ONLY
    through those descriptors and proves (`st_nlink == 0`) that what it
    removed is the pinned directory itself, never a replacement."""

    def __init__(self, parent: str | None = None, prefix: str = "rk-opstack-run-") -> None:
        path = tempfile.mkdtemp(prefix=prefix, dir=parent)  # created 0700, unique, O_EXCL
        self.path = path
        self.name = os.path.basename(path)
        pfd = fd = None
        try:
            pfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC)
            fd = os.open(self.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC, dir_fd=pfd)
            st = os.fstat(fd)
            lst = os.stat(self.name, dir_fd=pfd, follow_symlinks=False)
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o077)
                    or (lst.st_dev, lst.st_ino) != (st.st_dev, st.st_ino)):
                raise HarnessError("private run directory failed 0700/owner confinement checks")
            self.mnt_id = _fd_mount_id(fd)
        except (OSError, HarnessError) as e:
            for d in (fd, pfd):
                if d is not None:
                    os.close(d)
            try:
                os.rmdir(path)
            except OSError:
                pass
            if isinstance(e, HarnessError):
                raise
            raise HarnessError(f"cannot pin private run directory ({type(e).__name__})") from None
        self.fd: int | None = fd
        self.parent_fd: int | None = pfd
        self._ident = (st.st_dev, st.st_ino)

    def __enter__(self) -> "PrivateDir":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        self.cleanup()
        return False

    def verify(self) -> None:
        if self.fd is None:
            raise HarnessError("private run directory already cleaned up")
        try:
            st = os.lstat(self.path)
            fst = os.fstat(self.fd)
        except OSError:
            raise HarnessError("private run directory vanished") from None
        if (not stat.S_ISDIR(st.st_mode) or (st.st_dev, st.st_ino) != self._ident or (fst.st_dev, fst.st_ino) != self._ident
                or st.st_uid != os.geteuid() or (st.st_mode & 0o077)):
            raise HarnessError("private run directory was replaced or loosened; refusing to use it")

    @staticmethod
    def unique(stem: str, suffix: str = "") -> str:
        return f"{stem}-{secrets.token_hex(6)}{suffix}"

    def _check_name(self, name: str) -> None:
        if not _SAFE_NAME_RE.fullmatch(name) or name in (".", ".."):
            raise HarnessError("refusing unsafe private file name")

    def write(self, name: str, data: bytes) -> str:
        """Exclusively create `name` (0600) and return its path."""
        self._check_name(name)
        self.verify()
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _O_CLOEXEC, 0o600, dir_fd=self.fd)
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        return os.path.join(self.path, name)

    def create_empty(self, name: str) -> str:
        return self.write(name, b"")

    def read(self, name: str) -> bytes:
        self._check_name(name)
        self.verify()
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | _O_CLOEXEC, dir_fd=self.fd)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise HarnessError("private file is not a regular file")
            chunks = []
            while True:
                b = os.read(fd, 1 << 16)
                if not b:
                    break
                chunks.append(b)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def remove(self, name: str) -> None:
        if self.fd is None:
            return
        try:
            os.unlink(name, dir_fd=self.fd)
        except FileNotFoundError:
            pass

    def _empty_dir(self, dfd: int, depth: int) -> None:
        """Remove everything below the pinned descriptor `dfd`.  Child
        directories are opened `O_NOFOLLOW` relative to their pinned parent,
        must be the inode just listed and on the SAME mount (a mount point is
        never descended into), are emptied recursively and removed with
        `rmdir(name, dir_fd=parent)`, after which the child's own descriptor
        must report `st_nlink == 0` (proof the pinned child, not a swapped-in
        replacement, was removed).  Unlink errors are never ignored (only an
        entry that is already gone is tolerated)."""
        if depth > 16:
            raise HarnessError("private run directory nesting too deep; refusing to clean it")
        # Some filesystems (btrfs) snapshot a directory descriptor's readdir
        # range at open time; rewind before every listing so entries created
        # after the pin are seen, and repeat until empty.
        for _ in range(8):
            os.lseek(dfd, 0, os.SEEK_SET)
            names = os.listdir(dfd)
            if not names:
                return
            for name in names:
                try:
                    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if not stat.S_ISDIR(st.st_mode):
                    try:
                        os.unlink(name, dir_fd=dfd)
                    except FileNotFoundError:
                        pass
                    continue
                cfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC, dir_fd=dfd)
                try:
                    cst = os.fstat(cfd)
                    if (cst.st_dev, cst.st_ino) != (st.st_dev, st.st_ino):
                        raise HarnessError("private run directory entry was swapped during cleanup")
                    if _fd_mount_id(cfd) != self.mnt_id:
                        raise HarnessError("private run directory contains a mount point; refusing to descend into it")
                    self._empty_dir(cfd, depth + 1)
                    os.rmdir(name, dir_fd=dfd)
                    if os.fstat(cfd).st_nlink != 0:
                        raise HarnessError("private run subdirectory removal unconfirmed (st_nlink != 0 after rmdir)")
                finally:
                    os.close(cfd)
        raise HarnessError("private run directory kept refilling during cleanup")

    def cleanup(self) -> None:
        """Empty and remove the pinned directory through `fd` / `parent_fd`.
        Raises HarnessError when removal of exactly the pinned directory
        cannot be confirmed (it then stays behind for inspection)."""
        if self.fd is None or self.parent_fd is None:
            return
        fd, pfd = self.fd, self.parent_fd
        self.fd = self.parent_fd = None
        try:
            self._empty_dir(fd, 0)
            try:
                lst = os.stat(self.name, dir_fd=pfd, follow_symlinks=False)
            except FileNotFoundError:
                raise HarnessError("private run directory entry vanished before removal; removal unconfirmed") from None
            if (lst.st_dev, lst.st_ino) != self._ident:
                raise HarnessError("private run directory pathname now names a different directory; refusing to remove the replacement")
            os.rmdir(self.name, dir_fd=pfd)
            if os.fstat(fd).st_nlink != 0:
                raise HarnessError("private run directory removal unconfirmed (st_nlink != 0 after rmdir)")
        except OSError as e:
            raise HarnessError(f"private run directory cleanup failed ({type(e).__name__})") from None
        finally:
            os.close(fd)
            os.close(pfd)


# --------------------------------------------------------------------------
# X.509 facts (public certificate only; the key is presence-checked only)
# --------------------------------------------------------------------------

_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----")
_PEM_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----\s+([A-Za-z0-9+/=\s]+?)-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----")
_WEBHOOK_DENIAL_RE = re.compile(r'admission webhook "([^"]+)" denied the request')


def _decode_cert_file(path: str) -> dict[str, Any]:
    import _ssl  # CPython's decoder (also backs ssl.SSLSocket.getpeercert)

    return _ssl._test_decode_cert(path)  # type: ignore[attr-defined]


def _cert_time(s: str) -> int:
    return calendar.timegm(time.strptime(s, "%b %d %H:%M:%S %Y %Z"))


def _cn(name: Any) -> str:
    for rdn in name or ():
        for k, v in rdn:
            if k == "commonName":
                return v
    return ""


def _with_private_dir(workdir: PrivateDir | None, fn: Callable[[PrivateDir], Any]) -> Any:
    if workdir is not None:
        return fn(workdir)
    with PrivateDir(prefix="rk-opstack-x509-") as tmp:
        return fn(tmp)


def parse_cert_pem(pem: str, decoder: Callable[[str], dict[str, Any]] | None = None,
                   workdir: PrivateDir | None = None) -> dict[str, Any]:
    m = _PEM_CERT_RE.search(pem or "")
    if not m:
        return {"parsed": False, "error": "no PEM CERTIFICATE block"}
    try:
        der = base64.b64decode("".join(m.group(1).split()), validate=True)
    except (binascii.Error, ValueError):
        return {"parsed": False, "error": "PEM body is not base64"}
    if not der or der[0] != 0x30:
        return {"parsed": False, "error": "DER is not an ASN.1 SEQUENCE"}

    def decode(d: PrivateDir) -> Any:
        name = d.unique("cert", ".pem")
        try:
            path = d.write(name, (m.group(0) + "\n").encode())
            return (decoder or _decode_cert_file)(path)
        except Exception as e:  # decoder raises ssl.SSLError on garbage
            return {"__error__": f"x509 decode failed: {type(e).__name__}"}
        finally:
            d.remove(name)

    info = _with_private_dir(workdir, decode)
    if not isinstance(info, dict):
        return {"parsed": False, "error": "x509 decode failed"}
    if "__error__" in info:
        return {"parsed": False, "error": info["__error__"]}
    return {
        "parsed": True,
        "subject_cn": _cn(info.get("subject")),
        "issuer_cn": _cn(info.get("issuer")),
        "san_dns": sorted(v for k, v in info.get("subjectAltName") or () if k == "DNS"),
        "not_before": _cert_time(info["notBefore"]),
        "not_after": _cert_time(info["notAfter"]),
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def is_private_key_pem(text: str) -> bool:
    m = _PEM_KEY_RE.search(text or "")
    if not m or "ENCRYPTED PRIVATE KEY" in m.group(0):
        return False
    try:
        der = base64.b64decode("".join(m.group(1).split()), validate=True)
    except (binascii.Error, ValueError):
        return False
    return bool(der) and der[0] == 0x30


def verify_cert_key_pair(cert_pem: str, key_pem: str, workdir: PrivateDir | None = None) -> dict[str, Any]:
    """Parse both the X.509 certificate and private key with OpenSSL (via
    stdlib `ssl`) and verify the private key's public key matches the
    certificate's public key. Never logs or returns key bytes; the key is
    only ever written into the pinned private run directory (0600, exclusive
    create) and removed immediately."""
    cm = _PEM_CERT_RE.search(cert_pem or "")
    if not cm:
        return {"valid": False, "error": "tls.crt has no PEM CERTIFICATE block"}
    km = _PEM_KEY_RE.search(key_pem or "")
    if not km:
        return {"valid": False, "error": "tls.key has no PEM PRIVATE KEY block"}
    if "ENCRYPTED PRIVATE KEY" in km.group(0):
        return {"valid": False, "error": "tls.key is an encrypted private key"}
    try:
        kder = base64.b64decode("".join(km.group(1).split()), validate=True)
    except (binascii.Error, ValueError):
        return {"valid": False, "error": "tls.key PEM body is not valid base64"}
    if not kder or kder[0] != 0x30:
        return {"valid": False, "error": "tls.key DER is not an ASN.1 SEQUENCE"}

    def check(d: PrivateDir) -> dict[str, Any]:
        cname, kname = d.unique("crt", ".pem"), d.unique("key", ".pem")
        try:
            cpath = d.write(cname, (cm.group(0) + "\n").encode())
            kpath = d.write(kname, (km.group(0) + "\n").encode())
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # Empty password prevents any OpenSSL stdin passphrase prompt.
            ctx.load_cert_chain(certfile=cpath, keyfile=kpath, password="")
        except ssl.SSLError as e:
            msg = str(e).lower()
            if "key values mismatch" in msg or "mismatch" in msg:
                return {"valid": False, "error": "tls.key public key does not match tls.crt public key"}
            return {"valid": False, "error": "tls.key failed X.509 private key parsing"}
        except Exception as e:
            return {"valid": False, "error": f"tls.key verification failed: {type(e).__name__}"}
        finally:
            d.remove(cname)
            d.remove(kname)
        return {"valid": True, "error": ""}

    return _with_private_dir(workdir, check)


# --------------------------------------------------------------------------
# Pure evaluation
# --------------------------------------------------------------------------


def _check(cid: str, ok: bool, detail: str = "") -> dict[str, Any]:
    return {"id": cid, "ok": bool(ok), "detail": detail}


def eval_crds(spec: dict[str, Any], ev: dict[str, Any]) -> dict[str, Any]:
    bad = []
    crds = ev.get("crds") or {}
    for name in spec["crds"]:
        c = crds.get(name) or {}
        conds = c.get("conditions") or {}
        if not c.get("present"):
            bad.append(f"{name}: missing")
        elif conds.get("Established") != "True":
            bad.append(f"{name}: Established={conds.get('Established')!r}")
        elif conds.get("NamesAccepted") != "True":
            bad.append(f"{name}: NamesAccepted={conds.get('NamesAccepted')!r}")
        elif not c.get("owned"):
            bad.append(f"{name}: not owned by this run's release")
    inv = ev.get("crd_inventory")
    if not isinstance(inv, dict) or inv.get("error"):
        bad.append("live release CRD inventory not collected" + (f" ({inv.get('error')})" if isinstance(inv, dict) else ""))
    elif inv.get("unexpected_owned"):
        bad.append("release installed CRDs missing from the pinned inventory: " + ", ".join(inv["unexpected_owned"]))
    return _check(f"{spec['name']}/crds-established", not bad, "; ".join(bad) or f"{len(spec['crds'])} CRDs Established")


def eval_webhooks(spec: dict[str, Any], ev: dict[str, Any], op_ns: str) -> dict[str, Any]:
    bad = []
    cfgs = ev.get("webhook_configs") or {}
    endpoints = ev.get("endpoints") or {}
    wanted = [f"validating/{n}" for n in spec["validating_webhooks"]] + [f"mutating/{n}" for n in spec["mutating_webhooks"]]
    for key in wanted:
        cfg = cfgs.get(key) or {}
        if not cfg.get("present"):
            bad.append(f"{key}: missing")
            continue
        if not cfg.get("owned"):
            bad.append(f"{key}: not owned by this run's release")
        if not cfg.get("webhooks"):
            bad.append(f"{key}: has no webhooks")
        for w in cfg.get("webhooks") or []:
            if w.get("ca_bundle_len", 0) <= 0:
                bad.append(f"{key}/{w.get('name')}: empty caBundle")
            svc = w.get("service", "")
            if not svc.startswith(op_ns + "/"):
                bad.append(f"{key}/{w.get('name')}: service {svc!r} outside {op_ns}")
            elif endpoints.get(svc, 0) < 1:
                bad.append(f"{key}/{w.get('name')}: service {svc} has no Ready endpoints")
    return _check(f"{spec['name']}/webhooks-ready", not bad, "; ".join(bad) or f"{len(wanted)} webhook configs ready")


def eval_apiservices(spec: dict[str, Any], ev: dict[str, Any], op_ns: str) -> dict[str, Any]:
    bad = []
    apis = ev.get("apiservices") or {}
    endpoints = ev.get("endpoints") or {}
    for name in spec["apiservices"]:
        a = apis.get(name) or {}
        if not a.get("present"):
            bad.append(f"{name}: missing")
            continue
        if not a.get("owned"):
            bad.append(f"{name}: not owned by this run's release")
        if (a.get("conditions") or {}).get("Available") != "True":
            bad.append(f"{name}: Available={(a.get('conditions') or {}).get('Available')!r}")
        svc = a.get("service", "")
        if not svc.startswith(op_ns + "/"):
            bad.append(f"{name}: service {svc!r} outside {op_ns}")
        elif endpoints.get(svc, 0) < 1:
            bad.append(f"{name}: service {svc} has no Ready endpoints")
        if not a.get("discovery_ok"):
            bad.append(f"{name}: group/version discovery not served through aggregation")
    return _check(f"{spec['name']}/apiservices-available", not bad, "; ".join(bad) or f"{len(spec['apiservices'])} APIServices Available")


def eval_deployments(spec: dict[str, Any], ev: dict[str, Any]) -> dict[str, Any]:
    bad = []
    deps = ev.get("deployments") or {}
    for name in spec["deployments"]:
        d = deps.get(name) or {}
        if not d.get("present"):
            bad.append(f"{name}: missing")
        elif (d.get("conditions") or {}).get("Available") != "True":
            bad.append(f"{name}: Available={(d.get('conditions') or {}).get('Available')!r}")
        elif d.get("replicas", 0) < 1 or d.get("available", 0) < d.get("replicas", 0):
            bad.append(f"{name}: availableReplicas={d.get('available')} < replicas={d.get('replicas')}")
        elif not d.get("observed_current"):
            bad.append(f"{name}: status.observedGeneration behind metadata.generation")
    return _check(f"{spec['name']}/deployments-available", not bad, "; ".join(bad) or f"{len(spec['deployments'])} Deployments Available")


_WEBHOOK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")


def summarize_probe(r: "CmdResult", needle: str) -> dict[str, Any]:
    """Structured probe evidence: never the raw stderr (which can carry
    credential-helper output), only the denying webhook name, whether the
    expected reason was present, and an error category."""
    err = r.stderr or ""
    m = _WEBHOOK_DENIAL_RE.search(err)
    hook = m.group(1) if m and _WEBHOOK_NAME_RE.fullmatch(m.group(1)) else ""
    return {
        "rc": r.rc,
        "denied_by": hook,
        "reason_matched": (bool(hook) and needle in err[m.end():]) if m else False,
        "category": "" if r.rc == 0 else ("admission-denied" if hook else classify_kube_error(r)),
    }


def eval_webhook_probe(spec: dict[str, Any], ev: dict[str, Any]) -> dict[str, Any]:
    p = ev.get("webhook_probe") or {}
    needle = spec["webhook_probe_needle"]
    cfgs = ev.get("webhook_configs") or {}
    expected_hooks = {
        str(w.get("name"))
        for n in spec["validating_webhooks"]
        for w in ((cfgs.get(f"validating/{n}") or {}).get("webhooks") or [])
        if (cfgs.get(f"validating/{n}") or {}).get("present")
        and (cfgs.get(f"validating/{n}") or {}).get("owned")
        and w.get("name")
    }
    hook = str(p.get("denied_by") or "")
    if not p:
        ok, why = False, "webhook probe never ran"
    elif p.get("rc", 0) == 0:
        ok, why = False, "invalid object was ACCEPTED (server dry-run succeeded)"
    elif not hook:
        ok, why = False, f"rejection did not come from an admission webhook (category={p.get('category') or 'unknown'})"
    elif not expected_hooks:
        ok, why = False, "no owned validating webhook names collected to match denial against"
    elif hook not in expected_hooks:
        ok, why = False, f"denying webhook {hook!r} does not match operator validating webhooks {sorted(expected_hooks)}"
    elif p.get("reason_matched") is not True:
        ok, why = False, f"webhook denial lacks expected reason {needle!r}"
    else:
        ok, why = True, f"admission webhook {hook!r} denied the invalid object"
    return _check(f"{spec['name']}/webhook-admission-live", ok, why)


def eval_cert_manager(ev: dict[str, Any], now: float) -> dict[str, Any]:
    r = ev.get("reconcile") or {}
    bad = []
    if (r.get("issuer") or {}).get("conditions", {}).get("Ready") != "True":
        bad.append("Issuer not Ready=True")
    cert = r.get("certificate") or {}
    if cert.get("conditions", {}).get("Ready") != "True":
        bad.append("Certificate not Ready=True")
    if int(cert.get("revision") or 0) < 1:
        bad.append("Certificate status.revision < 1 (never issued)")
    sec = r.get("secret") or {}
    if not sec.get("present"):
        bad.append("issued Secret missing")
    else:
        if sec.get("type") != "kubernetes.io/tls":
            bad.append(f"Secret type {sec.get('type')!r} != kubernetes.io/tls")
        if not {"tls.crt", "tls.key"} <= set(sec.get("keys") or []):
            bad.append("Secret lacks tls.crt/tls.key")
        if (sec.get("annotations") or {}).get("cert-manager.io/certificate-name") != CM_CERT:
            bad.append("Secret not annotated as issued for the Certificate")
    prov = r.get("secret_provenance") or {}
    if prov.get("run_created") is not True:
        bad.append("issued Secret is not the run-created target Secret (creation UID differs, or it is being deleted)")
    if prov.get("issued_for_certificate") is not True:
        bad.append("Secret lacks cert-manager's issued markers for the run's Certificate")
    x = r.get("x509") or {}
    exp = r.get("expected") or {}
    if not x.get("parsed"):
        bad.append(f"tls.crt is not a valid X.509 certificate ({x.get('error', 'unparsed')})")
    else:
        if x.get("subject_cn") != exp.get("cn"):
            bad.append(f"subject CN {x.get('subject_cn')!r} != {exp.get('cn')!r}")
        if x.get("issuer_cn") != x.get("subject_cn"):
            bad.append("self-signed certificate issuer != subject")
        missing = sorted(set(exp.get("dns") or []) - set(x.get("san_dns") or []))
        if missing or not exp.get("dns"):
            bad.append(f"SAN DNS names missing {missing}")
        if not (x.get("not_before", now + 1) <= now + 300):
            bad.append("certificate notBefore is in the future")
        if not (x.get("not_after", 0) > now + 3600):
            bad.append("certificate already expired or expires within an hour")
    if r.get("key_matches_cert") is not True:
        bad.append(r.get("key_error") or "tls.key is not a valid private key matching tls.crt")
    if not r.get("ca_matches_cert"):
        bad.append("self-signed ca.crt does not equal tls.crt")
    return _check("cert-manager/reconcile", not bad, "; ".join(bad) or "self-signed Certificate issued a valid X.509 Secret")


def _quantity(v: Any) -> float | None:
    if v is None or isinstance(v, bool):
        return None
    s = str(v).strip()
    if not s:
        return None
    try:
        if s.endswith("m"):
            val = float(s[:-1]) / 1000.0
        elif s.endswith("k"):
            val = float(s[:-1]) * 1000.0
        else:
            val = float(s)
    except ValueError:
        return None
    if not math.isfinite(val):
        return None
    return val


def eval_keda(ev: dict[str, Any]) -> dict[str, Any]:
    r = ev.get("reconcile") or {}
    bad = []
    want = int(r.get("expected_replicas") or 0)
    if want < 2:
        bad.append("expected replica count must exceed minReplicaCount to prove scaling")
    so = r.get("scaledobject") or {}
    sc = so.get("conditions") or {}
    if sc.get("Ready") != "True":
        bad.append("ScaledObject not Ready=True")
    if sc.get("Active") != "True":
        bad.append("ScaledObject not Active=True")
    hpa = r.get("hpa") or {}
    if not hpa.get("present"):
        bad.append("KEDA did not create an HPA")
    else:
        if so.get("hpa_name") != hpa.get("name"):
            bad.append("ScaledObject status.hpaName does not name the observed HPA")
        if not any(k == "ScaledObject" and n == KEDA_SO and c for k, n, c in hpa.get("owners") or []):
            bad.append("HPA is not controller-owned by the ScaledObject")
        if hpa.get("metric_types") != ["External"]:
            bad.append(f"HPA metric types {hpa.get('metric_types')} != ['External']")
        if hpa.get("scale_target") != f"Deployment/{KEDA_TARGET}":
            bad.append(f"HPA targets {hpa.get('scale_target')!r}")
        if hpa.get("desired") != want:
            bad.append(f"HPA desiredReplicas={hpa.get('desired')} != {want}")
    em = r.get("external_metrics") or {}
    items = em.get("items") or []
    requested_metric = str(em.get("requested_metric_name") or hpa.get("metric_name") or "")
    vals = [_quantity(i.get("metric_value")) for i in items]
    if em.get("rc", 1) != 0 or not vals:
        bad.append("external.metrics.k8s.io returned no value for the ScaledObject metric")
    else:
        if not requested_metric:
            bad.append("HPA requested external metric name missing")
        elif any(i.get("metricName") != requested_metric for i in items):
            got_names = [i.get("metricName") for i in items]
            bad.append(f"external metricName mismatch: got {got_names!r}, want {requested_metric!r}")
        if any(v is None or not math.isfinite(v) for v in vals):
            bad.append(f"external metric value is non-finite or non-numeric: {[i.get('metric_value') for i in items]!r}")
        else:
            total = sum(v for v in vals if v is not None)
            if not (math.isfinite(total) and abs(total - want) <= 1e-6):
                bad.append(f"external metric value {vals} != {want}")
    tgt = r.get("target") or {}
    if tgt.get("spec_replicas") != want or tgt.get("ready_replicas") != want:
        bad.append(f"target scaled to spec={tgt.get('spec_replicas')} ready={tgt.get('ready_replicas')}, want {want}")
    return _check("keda/reconcile", not bad, "; ".join(bad) or f"ScaledObject scaled target to {want} via external metrics")


def eval_external_secrets(ev: dict[str, Any]) -> dict[str, Any]:
    r = ev.get("reconcile") or {}
    bad = []
    if (r.get("store") or {}).get("conditions", {}).get("Ready") != "True":
        bad.append("SecretStore not Ready=True")
    if (r.get("externalsecret") or {}).get("conditions", {}).get("Ready") != "True":
        bad.append("ExternalSecret not Ready=True")
    t = r.get("target_secret") or {}
    if not t.get("present"):
        bad.append("target Secret missing")
    else:
        if t.get("keys") != [ESO_SECRET_KEY]:
            bad.append(f"target Secret keys {t.get('keys')} != [{ESO_SECRET_KEY!r}]")
        if not any(k == "ExternalSecret" and n == ESO_ES and c for k, n, c in t.get("owners") or []):
            bad.append("target Secret is not controller-owned by the ExternalSecret")
        if t.get("value_matches") is not True:
            bad.append("target Secret value does not match the synthetic provider value")
    return _check("external-secrets/reconcile", not bad, "; ".join(bad) or "ExternalSecret synced the synthetic value")


def eval_reconcile(name: str, ev: dict[str, Any], now: float) -> dict[str, Any]:
    if name == "cert-manager":
        return eval_cert_manager(ev, now)
    if name == "keda":
        return eval_keda(ev)
    if name == "external-secrets":
        return eval_external_secrets(ev)
    return _check(f"{name}/reconcile", False, "no verifier")


def eval_operator(spec: dict[str, Any], ev: dict[str, Any], op_ns: str, now: float) -> list[dict[str, Any]]:
    name = spec["name"]
    chart = ev.get("chart") or {}
    checks = [_check(f"{name}/chart-pinned", chart.get("sha256_ok") is True and chart.get("sha256") == spec["chart"]["sha256"],
                     "chart tarball sha256 matches versions.json" if chart.get("sha256_ok") else "chart checksum not verified")]
    foreign = (ev.get("preflight") or {}).get("foreign") or []
    checks.append(_check(f"{name}/preflight-no-foreign-install", not foreign,
                         "no pre-existing cluster-scoped objects" if not foreign else "pre-existing objects left untouched: " + ", ".join(foreign)))
    inst = ev.get("install") or {}
    checks.append(_check(f"{name}/install", inst.get("rc", 1) == 0 and not foreign, inst.get("detail", "")))
    if foreign or inst.get("rc", 1) != 0:
        return checks
    if ev.get("error"):
        checks.append(_check(f"{name}/no-harness-error", False, str(ev["error"])))
    checks += [eval_crds(spec, ev), eval_webhooks(spec, ev, op_ns), eval_apiservices(spec, ev, op_ns), eval_deployments(spec, ev), eval_webhook_probe(spec, ev), eval_reconcile(name, ev, now)]
    return checks


def eval_soak(soak: dict[str, Any] | None) -> dict[str, Any] | None:
    if not soak or not soak.get("requested_s"):
        return None
    bad = []
    if soak.get("observed_s", 0) < soak["requested_s"]:
        bad.append(f"observed {soak.get('observed_s')}s < requested {soak['requested_s']}s")
    if soak.get("samples", 0) < 2:
        bad.append("fewer than 2 credited health samples")
    failed_samples = int(soak.get("failed_samples") or 0)
    sample_errors = list(soak.get("sample_errors") or [])
    if failed_samples > 0 or sample_errors:
        detail = "; ".join(sample_errors[:5]) if sample_errors else f"{failed_samples} failed samples"
        bad.append(f"failed pod-list/coverage samples ({failed_samples}): {detail}")
    restarts_map = soak.get("restarts_delta") or {}
    observed_min = soak.get("observed_pods_min")
    if not restarts_map or (observed_min is not None and int(observed_min) < 1):
        bad.append("no operator pods observed during soak")
    expected_deps = int(soak.get("expected_deployments") or 0)
    if expected_deps > 0 and observed_min is not None and int(observed_min) < expected_deps:
        bad.append(f"observed {observed_min} pods < {expected_deps} expected operator deployments")
    gap = soak.get("max_sample_gap_s")
    if not isinstance(gap, (int, float)) or isinstance(gap, bool) or not math.isfinite(gap) or gap > SOAK_MAX_SAMPLE_GAP_S:
        bad.append(f"largest gap between credited samples {gap!r}s exceeds the {SOAK_MAX_SAMPLE_GAP_S}s observation bound")
    if soak.get("not_ready"):
        bad.append(f"{len(soak['not_ready'])} not-ready observations")
    restarts = {k: v for k, v in restarts_map.items() if v}
    if restarts:
        bad.append(f"container restarts during soak: {restarts}")
    return _check("soak/operator-pods-healthy", not bad, "; ".join(bad) or f"{soak.get('samples')} samples healthy over {soak.get('observed_s')}s")


# --------------------------------------------------------------------------
# Teardown
# --------------------------------------------------------------------------

STEP_DELETE_CRS = "delete-custom-resources"
STEP_VERIFY_DRAINED = "verify-finalizers-drained"
STEP_HELM_UNINSTALL = "helm-uninstall"
STEP_DELETE_CLUSTER = "delete-owned-cluster-objects"
STEP_DELETE_NS = "delete-run-namespaces"
STEP_VERIFY_GONE = "verify-no-leftovers"


def teardown_plan(installed_ops: list[str], attempted_ops: list[str]) -> list[tuple[str, str]]:
    """Ordered (step, operator) pairs: CRs of every operator are deleted and
    confirmed drained while all operators still run; only then operators are
    uninstalled (reverse install order), then owned cluster-scoped objects,
    then this run's namespaces."""
    rev_attempted = list(reversed(attempted_ops))
    rev_installed = [o for o in rev_attempted if o in installed_ops]
    plan: list[tuple[str, str]] = []
    plan += [(STEP_DELETE_CRS, o) for o in rev_installed]
    plan += [(STEP_VERIFY_DRAINED, o) for o in rev_installed]
    plan += [(STEP_HELM_UNINSTALL, o) for o in rev_installed]
    plan += [(STEP_DELETE_CLUSTER, o) for o in rev_attempted]
    plan.append((STEP_DELETE_NS, "*"))
    plan.append((STEP_VERIFY_GONE, "*"))
    return plan


def teardown_order_problems(steps: list[dict[str, Any]]) -> list[str]:
    idx: dict[tuple[str, str], int] = {}
    for i, s in enumerate(steps):
        idx.setdefault((s["step"], s["operator"]), i)
    problems = []
    first_uninstall = min((i for (st, _), i in idx.items() if st == STEP_HELM_UNINSTALL), default=None)
    first_ns = min((i for (st, _), i in idx.items() if st == STEP_DELETE_NS), default=None)
    for (st, op), i in idx.items():
        if st == STEP_DELETE_CRS:
            if first_uninstall is not None and i > first_uninstall:
                problems.append(f"{op}: custom resources deleted after an operator was uninstalled")
            if (STEP_VERIFY_DRAINED, op) not in idx:
                problems.append(f"{op}: finalizer drain never verified")
        if st == STEP_VERIFY_DRAINED and first_uninstall is not None and i > first_uninstall:
            problems.append(f"{op}: drain verified after an operator was uninstalled")
        if st in (STEP_HELM_UNINSTALL, STEP_DELETE_CLUSTER) and first_ns is not None and i > first_ns:
            problems.append(f"{op}: {st} after namespace deletion")
        if st == STEP_HELM_UNINSTALL and (STEP_DELETE_CRS, op) not in idx:
            problems.append(f"{op}: uninstalled without deleting its custom resources first")
    return problems


def eval_teardown(td: dict[str, Any]) -> dict[str, Any]:
    steps = td.get("steps") or []
    bad = [f"{s['step']}[{s['operator']}]: {s.get('detail', '')}" for s in steps if not s.get("ok")]
    bad += teardown_order_problems(steps)
    if td.get("leftovers"):
        bad.append("leftovers: " + ", ".join(td["leftovers"]))
    if not any(s["step"] == STEP_VERIFY_GONE for s in steps):
        bad.append("teardown never verified leftovers")
    return _check("teardown/ownership-scoped-clean", not bad, "; ".join(bad) or "all run-owned objects removed in finalizer-safe order")


# --------------------------------------------------------------------------
# Gate verdict
# --------------------------------------------------------------------------


def compute_gate(
    identity: dict[str, Any],
    configured: list[str],
    selected: list[str],
    all_checks: list[dict[str, Any]],
    *,
    using_default_versions: bool = True,
    signal_received: bool = False,
) -> tuple[bool, list[str]]:
    reasons = []
    if not using_default_versions:
        reasons.append("custom --versions override never counts for the gate")
    if signal_received:
        reasons.append("run interrupted by signal")
    if identity.get("allow_control"):
        reasons.append("--allow-control run never counts for the gate")
    if not identity.get("is_rustkube"):
        reasons.append("target /version is not RustKube (compiler=rustc, gitCommit=rustkube)")
    missing = [op for op in REQUIRED_GATE_OPERATORS if op not in selected]
    for c in configured:
        if c not in selected and c not in missing:
            missing.append(c)
    if missing:
        reasons.append("partial operator set (missing: " + ", ".join(missing) + ")")
    failed = [c["id"] for c in all_checks if not c.get("ok")]
    if failed:
        reasons.append("failed checks: " + ", ".join(failed))
    if not all_checks:
        reasons.append("no checks ran")
    return (not reasons, reasons)


def soak_floor_gaps(selected: list[str], soak: dict[str, Any] | None) -> list[str]:
    """Why a soak does NOT cover "all operator pods healthy for 24h".

    Coverage needs (a) >= SOAK_FLOOR_S (24 h) requested AND observed, (b) the FULL
    required operator set selected AND actually monitored by the soak, and
    (c) a bounded observation interval: every gap between consecutive
    credited samples (window start and end included) <= SOAK_MAX_SAMPLE_GAP_S."""
    s = soak or {}
    gaps: list[str] = []
    if int(s.get("requested_s") or 0) < SOAK_FLOOR_S:
        gaps.append(f"soak requested {int(s.get('requested_s') or 0)}s < {SOAK_FLOOR_S}s")
    if int(s.get("observed_s") or 0) < SOAK_FLOOR_S:
        gaps.append(f"soak observed {int(s.get('observed_s') or 0)}s < {SOAK_FLOOR_S}s")
    monitored = set(s.get("operators") or [])
    missing = [op for op in REQUIRED_GATE_OPERATORS if op not in selected or op not in monitored]
    if missing:
        gaps.append("operators not selected/monitored by the soak: " + ", ".join(missing))
    gap = s.get("max_sample_gap_s")
    if not isinstance(gap, (int, float)) or isinstance(gap, bool) or not math.isfinite(gap) or gap > SOAK_MAX_SAMPLE_GAP_S:
        gaps.append(f"largest sample gap {gap!r}s exceeds {SOAK_MAX_SAMPLE_GAP_S}s")
    observed = int(s.get("observed_s") or 0)
    if int(s.get("samples") or 0) < max(2, math.ceil(observed / SOAK_MAX_SAMPLE_GAP_S)):
        gaps.append(f"{int(s.get('samples') or 0)} credited samples cannot cover {observed}s at <= {SOAK_MAX_SAMPLE_GAP_S}s spacing")
    return gaps


def exit_criteria_coverage(selected: list[str], op_checks: dict[str, list[dict[str, Any]]], soak_check: dict[str, Any] | None,
                           soak: dict[str, Any] | None) -> list[dict[str, Any]]:
    keda_ok = None
    if "keda" in selected:
        keda_ok = all(c["ok"] for c in op_checks.get("keda", [])) and bool(op_checks.get("keda"))
    soak_gaps = soak_floor_gaps(selected, soak)
    soak_cov = not soak_gaps
    soak_s = int((soak or {}).get("requested_s") or 0)
    return [
        {"criterion": EXIT_CRITERIA[0], "covered": False, "ok": None,
         "note": "needs the homelab's private Tailscale operator values/credentials; outside this public-synthetic harness"},
        {"criterion": EXIT_CRITERIA[1], "covered": "keda" in selected, "ok": keda_ok,
         "note": "ScaledObject -> External-metric HPA -> target replicas via external.metrics.k8s.io"},
        {"criterion": EXIT_CRITERIA[2], "covered": soak_cov, "ok": ((soak_check or {}).get("ok") is True) if soak_cov else None,
         "note": f"--soak-seconds {soak_s} over the full operator set with <= {SOAK_MAX_SAMPLE_GAP_S}s sample gaps"
                 + ("" if soak_cov else "; not covered: " + "; ".join(soak_gaps))},
    ]


# --------------------------------------------------------------------------
# Cluster I/O
# --------------------------------------------------------------------------


class CmdResult:
    __slots__ = ("argv", "rc", "stdout", "stderr")

    def __init__(self, argv: list[str], rc: int, stdout: str, stderr: str) -> None:
        self.argv, self.rc, self.stdout, self.stderr = argv, rc, stdout, stderr


# Indirection so tests can observe spawning / signalling without patching the stdlib.
POPEN: Callable[..., subprocess.Popen] = subprocess.Popen  # type: ignore[type-arg]
KILLPG: Callable[[int, int], None] = os.killpg
# pgid -> Popen for every child process group this harness owns whose cleanup
# (group empty AND leader reaped exactly once) is not yet confirmed.
LIVE_GROUPS: dict[int, subprocess.Popen] = {}  # type: ignore[type-arg]

# Child environment: every Helm / kubectl / Kubernetes override and every
# proxy variable is stripped, so `--kubeconfig <snapshot>` + `--context` are
# the ONLY inputs selecting the cluster (no HELM_KUBEAPISERVER/KUBETOKEN/
# KUBEASUSER/KUBECONTEXT/NAMESPACE/DRIVER, no KUBECONFIG/KUBERC, no
# HTTP(S)_PROXY/ALL_PROXY/NO_PROXY in any case).
_CHILD_ENV_DROP_PREFIXES = ("HELM_", "KUBE")


def child_env(environ: dict[str, str] | Any) -> dict[str, str]:
    env = {k: v for k, v in dict(environ).items()
           if not k.upper().startswith(_CHILD_ENV_DROP_PREFIXES) and "PROXY" not in k.upper()}
    env["KUBERC"] = "off"  # kubectl >= 1.33: never load user preference/alias overrides
    return env


def _leader_status(pid: int) -> tuple[str, int | None]:
    """`("running"|"exited"|"lost", returncode)` for our child `pid` WITHOUT
    reaping it (`waitid(P_PID, pid, WEXITED | WNOWAIT | WNOHANG)`): an
    exited-but-unreaped leader keeps its PID (= the pgid) reserved, so the
    group ID can never be recycled while we signal it.  "lost" means the
    leader was reaped behind our back (ECHILD)."""
    try:
        si = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
    except ChildProcessError:
        return "lost", None
    if si is None:
        return "running", None
    return "exited", (si.si_status if si.si_code == os.CLD_EXITED else -si.si_status)


def _group_has_live_member(pgid: int) -> bool:
    """True if any non-zombie process is in process group `pgid` (`/proc`
    scan; a zombie leader still answers `killpg(pgid, 0)`).  An unreadable
    `/proc` fails closed (reported alive)."""
    try:
        entries = os.listdir("/proc")
    except OSError:
        return True
    for e in entries:
        if not e.isdigit():
            continue
        try:
            with open(f"/proc/{e}/stat", "rb") as f:
                data = f.read()
        except OSError:
            continue  # exited while we scanned
        try:
            fields = data.rsplit(b")", 1)[1].split()
            state, pgrp = fields[0], int(fields[2])
        except (IndexError, ValueError):
            return True
        if pgrp == pgid and state not in (b"Z", b"X"):
            return True
    return False


def _group_alive(pgid: int) -> bool:
    try:
        KILLPG(pgid, 0)
    except ProcessLookupError:
        return False  # ESRCH is terminal: nothing is left in the group
    except PermissionError:
        return True
    return _group_has_live_member(pgid)


def _reap_leader_once(proc: subprocess.Popen) -> bool:  # type: ignore[type-arg]
    """Reap the exited, still-unreaped group leader exactly once (last)."""
    deadline = time.monotonic() + 2.0
    while True:
        try:
            wpid, sts = os.waitpid(proc.pid, os.WNOHANG)
        except ChildProcessError:
            return False  # lost behind our back: unconfirmed
        if wpid == proc.pid:
            proc.returncode = os.waitstatus_to_exitcode(sts)
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def reap_process_group(proc: subprocess.Popen, grace_s: float = 2.0, kill_wait_s: float = 10.0) -> bool:  # type: ignore[type-arg]
    """Signal the child's whole process group (SIGTERM, then SIGKILL) until
    no live member remains, keeping the leader UNREAPED throughout so its
    pgid cannot be reused; then reap the leader exactly once.  Never signals
    a group whose leader was already reaped (by Popen or anyone else).
    Returns True only when the group is empty AND the leader was reaped."""
    pgid = proc.pid  # start_new_session=True: the child leads its own group
    try:
        if proc.returncode is not None or _leader_status(proc.pid)[0] == "lost":
            return False  # leader reaped elsewhere: its pgid may be recycled; never killpg it
        gone = not _group_alive(pgid)
        for sig, wait_s in ((signal.SIGTERM, grace_s), (signal.SIGKILL, kill_wait_s)):
            if gone:
                break
            if _leader_status(proc.pid)[0] == "lost":
                return False
            try:
                KILLPG(pgid, sig)
            except ProcessLookupError:
                gone = True
                break
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline:
                if not _group_alive(pgid):
                    gone = True
                    break
                time.sleep(0.02)
        if not gone:
            return False
        return _reap_leader_once(proc)
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass


def reap_all_live_groups() -> list[int]:
    """Final sweep.  Returns the pgids whose cleanup stays UNCONFIRMED; they
    are never dropped from the registry (the caller fails the run)."""
    unconfirmed: list[int] = []
    with SIGNAL_GATE.defer():
        for pgid, proc in list(LIVE_GROUPS.items()):
            if reap_process_group(proc):
                LIVE_GROUPS.pop(pgid, None)
            else:
                unconfirmed.append(pgid)
    return unconfirmed


def _drain_child(proc: subprocess.Popen, data: bytes | None, deadline: float) -> tuple[bytes, bytes, bool]:  # type: ignore[type-arg]
    """Pump stdin / stdout / stderr until both outputs reach EOF or the
    deadline passes (third value True).  Never waits on / reaps the child.

    stdin's numeric fd is captured ONCE before the loop and cleared (-1) the
    moment stdin is unregistered and closed: a closed file object's
    `fileno()` raises `ValueError`, so the loop never asks it again."""
    sel = selectors.DefaultSelector()
    bufs: dict[int, list[bytes]] = {}
    pending = memoryview(data or b"")
    stdin_fd = -1
    try:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                os.set_blocking(stream.fileno(), False)
                bufs[stream.fileno()] = []
                sel.register(stream.fileno(), selectors.EVENT_READ)
        if proc.stdin is not None:
            if len(pending):
                stdin_fd = proc.stdin.fileno()
                os.set_blocking(stdin_fd, False)
                sel.register(stdin_fd, selectors.EVENT_WRITE)
            else:
                proc.stdin.close()
        while sel.get_map():
            left = deadline - time.monotonic()
            if left <= 0:
                return b"", b"", True
            for key, _ in sel.select(min(left, 0.5)):
                if key.fd == stdin_fd:
                    try:
                        pending = pending[os.write(key.fd, pending[:1 << 16]):]
                    except BlockingIOError:
                        continue
                    except BrokenPipeError:
                        pending = memoryview(b"")
                    if not len(pending):
                        sel.unregister(key.fd)
                        stdin_fd = -1  # closed below: never compared or asked for its fileno() again
                        if proc.stdin is not None:
                            proc.stdin.close()
                    continue
                try:
                    chunk = os.read(key.fd, 1 << 16)
                except BlockingIOError:
                    continue
                if chunk:
                    bufs[key.fd].append(chunk)
                else:
                    sel.unregister(key.fd)
    finally:
        sel.close()
    out = b"".join(bufs.get(proc.stdout.fileno(), [])) if proc.stdout is not None else b""
    err = b"".join(bufs.get(proc.stderr.fileno(), [])) if proc.stderr is not None else b""
    return out, err, False


def subprocess_runner(argv: list[str], input_text: str | None = None, timeout: float = 120.0) -> CmdResult:
    """Run `argv` in its OWN process group (`start_new_session=True`) with a
    scrubbed environment (`child_env`).

    Signals are deferred while the child is spawned and registered, so a
    SIGTERM can never land between fork and bookkeeping; a deferred signal is
    re-raised right after registration.  Output is drained WITHOUT reaping
    the leader (its exit status is read with `WNOWAIT`), so whatever happens
    (normal exit, timeout, GateSignal) the entire group is signalled /
    escalated while its pgid is still reserved, and the leader is reaped
    once, last -- also deferred, so cleanup is never interrupted half way.
    A group whose cleanup is unconfirmed stays registered."""
    gate = SIGNAL_GATE
    with gate.defer():
        try:
            proc = POPEN(argv, stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env(os.environ),
                         start_new_session=True)
        except OSError as e:
            return CmdResult(argv, 127, "", f"cannot execute {Path(argv[0]).name}: {e.strerror}")
        LIVE_GROUPS[proc.pid] = proc
    try:
        gate.release_pending()
        deadline = time.monotonic() + timeout
        data = input_text.encode() if input_text is not None else None
        out_b, err_b, timed_out = _drain_child(proc, data, deadline)
        state, rc = _leader_status(proc.pid)
        while state == "running" and not timed_out:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.005)
            state, rc = _leader_status(proc.pid)
        if timed_out:
            return CmdResult(argv, 124, "", f"timed out after {timeout:.0f}s")
        if state == "lost" or rc is None:
            return CmdResult(argv, 125, "", "child exit status lost (leader reaped elsewhere)")
        return CmdResult(argv, rc, out_b.decode("utf-8", "replace"), err_b.decode("utf-8", "replace"))
    finally:
        with gate.defer():
            if reap_process_group(proc):
                LIVE_GROUPS.pop(proc.pid, None)  # confirmed: group empty AND leader reaped once


def classify_kube_error(r: CmdResult) -> str:
    """Return a non-sensitive structured error category without exposing raw
    subprocess stderr or credential-helper output."""
    err = (r.stderr or "").lower()
    if r.rc == 124 or "timed out" in err or "timeout" in err:
        return "timeout"
    if r.rc == 127 or "cannot execute" in err:
        return "binary-not-found"
    if "alreadyexists" in err or "already exists" in err:
        return "already-exists"
    if "precondition" in err or "uid in precondition" in err:
        return "precondition-failed"
    if "notfound" in err or "not found" in err:
        return "not-found"
    if "forbidden" in err or "403" in err:
        return "forbidden"
    if any(k in err for k in ("unauthorized", "401", "provide credentials", "exec plugin", "credential")):
        return "auth-error"
    if any(k in err for k in ("x509:", "tls", "certificate signed by unknown")):
        return "tls-error"
    if "context" in err and any(k in err for k in ("does not exist", "not found", "no current context", "cannot be found")):
        return "invalid-context"
    if any(k in err for k in ("error loading config", "invalid configuration", "no such file", "permission denied")):
        return "kubeconfig-error"
    if any(k in err for k in ("unable to connect", "connection refused", "dial tcp", "no such host", "eof", "network is unreachable")):
        return "connection-failed"
    if r.rc == 0:
        return "invalid-response"
    return f"subprocess-error(rc={r.rc})"


def classify_helm_error(r: CmdResult) -> str:
    """Structured, non-sensitive category for a failed helm invocation.  Raw
    Helm stderr (which can carry credential-helper / exec-plugin output)
    never reaches evidence, logs or the published report."""
    err = (r.stderr or "").lower()
    if r.rc == 124 or "timed out" in err or "context deadline exceeded" in err:
        return "timeout"
    if r.rc == 127:
        return "binary-not-found"
    if "release: not found" in err:
        return "release-not-found"
    if "cannot be imported into the current release" in err or "invalid ownership metadata" in err:
        return "ownership-conflict"
    if "cannot re-use a name that is still in use" in err:
        return "release-name-in-use"
    if "admission webhook" in err and "denied" in err:
        return "admission-denied"
    if "failed calling webhook" in err:
        return "webhook-unavailable"
    if "chart" in err and any(k in err for k in ("failed to load", "not found", "invalid", "no such file")):
        return "chart-error"
    return classify_kube_error(r)


def is_helm_release_not_found(r: CmdResult) -> bool:
    """Return True ONLY when Helm confirms the release does not exist (never on
    timeouts, auth failures, or transport errors): the whole stderr must be
    Helm's own `Error: release: not found` line (plus optional warnings)."""
    if r.rc == 0:
        return False
    lines = [ln.strip() for ln in (r.stderr or "").splitlines() if ln.strip()]
    rest = [ln for ln in lines if not ln.lower().startswith("warning:")]
    return len(rest) == 1 and rest[0].lower() == "error: release: not found"


# kubectl's one-line rendering of an API `StatusError`: either the bare
# server message (`kubectl get`) or the message prefixed with the object
# source kubectl was processing (`kubectl create -f -` prints
# `error when creating "STDIN": `).  Group 2 is the qualified resource
# (`namespaces`, `deployments.apps`, `scaledobjects.keda.sh`), group 3 the name.
_API_STATUS_LINE_RE = re.compile(
    r'^Error from server \((NotFound|AlreadyExists)\): (?:error when (?:creating|deleting) "[^"]+": )?'
    r'(?:(\S+) )?"([^"]*)" (not found|already exists)$')
_API_STATUS_TAIL = {"NotFound": "not found", "AlreadyExists": "already exists"}


def _api_status(r: CmdResult, reason: str, name: str, resource: str = "") -> bool:
    if r.rc == 0 or not name:
        return False
    plural, _, group = resource.partition(".")
    for text in (r.stdout or "", r.stderr or ""):
        s = text.strip()
        if s.startswith("{"):
            try:
                doc = json.loads(s)
            except ValueError:
                doc = None
            details = (doc.get("details") or {}) if isinstance(doc, dict) else {}
            if (isinstance(doc, dict) and doc.get("kind") == "Status" and doc.get("reason") == reason
                    and doc.get("code") == (404 if reason == "NotFound" else 409)
                    and details.get("name") == name
                    and (not resource or (details.get("kind") == plural and (details.get("group") or "") == group))):
                return True
    lines = [ln.strip() for ln in (r.stderr or "").splitlines() if ln.strip()]
    rest = [ln for ln in lines if not ln.startswith("Warning: ")]
    if len(rest) != 1:
        return False
    m = _API_STATUS_LINE_RE.match(rest[0])
    if not m or m.group(1) != reason or m.group(4) != _API_STATUS_TAIL[reason]:
        return False
    return m.group(3) == name and (not resource or m.group(2) == resource)


def is_api_not_found(r: CmdResult, name: str, resource: str = "") -> bool:
    """True ONLY for a confirmed Kubernetes API NotFound for exactly `name`
    (`Error from server (NotFound): <res> "<name>" not found`, optionally
    prefixed by kubectl's `error when deleting "<source>": `, or a structured
    `Status{reason: NotFound, code: 404, details.name: <name>}`).  Any other
    "not found" text (a missing credential exec helper, an unknown resource
    type, a missing kubeconfig file) is a lookup FAILURE, never absence.
    With `resource` (qualified, e.g. `deployments.apps`) the resource must
    match exactly too."""
    return _api_status(r, "NotFound", name, resource)


def is_api_already_exists(r: CmdResult, name: str, resource: str = "") -> bool:
    """True ONLY for a confirmed API AlreadyExists for exactly `name` (and,
    when given, exactly the qualified `resource`).  Accepts real kubectl's
    create-only rendering `Error from server (AlreadyExists): error when
    creating "STDIN": <resource> "<name>" already exists`."""
    return _api_status(r, "AlreadyExists", name, resource)


def is_api_conflict(r: CmdResult) -> bool:
    """True for an API 409 Conflict (e.g. a failed DELETE precondition:
    the object changed since it was read)."""
    if r.rc == 0:
        return False
    for text in (r.stdout or "", r.stderr or ""):
        s = text.strip()
        if s.startswith("{"):
            try:
                doc = json.loads(s)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and doc.get("kind") == "Status" and doc.get("code") == 409 and doc.get("reason") == "Conflict":
                return True
    return any(ln.strip().startswith("Error from server (Conflict):") for ln in (r.stderr or "").splitlines())


# Final-scan settle watches.  Every namespaced type is watched CONCURRENTLY
# (one kubectl per type, all released by one barrier) as a KEP-3157 WatchList
# (`sendInitialEvents=true&resourceVersionMatch=NotOlderThan&
# allowWatchBookmarks=true`, `resourceVersion` = the revision read before the
# first LIST, server-side `timeoutSeconds`): the SERVER streams the type's
# complete state at the revision the watch was registered at, closed by an
# `initial-events-end` BOOKMARK carrying that revision (`rv_open`), then
# every later change in order.  Alongside the watches ONE cutoff revision is
# read from the server (`rv_cutoff`, `SETTLE_CUTOFF_DELAY_S` after release).
# Overlap is proven from server facts, never from client launch instants:
#   * every watch's `rv_open <= rv_cutoff`: it was registered on the server
#     no later than the cutoff read was served (or nothing was written in
#     between, so its snapshot IS the cutoff state);
#   * the cutoff read completed at least `SETTLE_CUTOFF_MARGIN_S` before
#     `earliest launch + timeoutSeconds` -- a lower bound on EVERY watch's
#     server-side close (a watch cannot be registered before its client was
#     launched, and the server keeps it open `timeoutSeconds` from then).
# A server (rk-apiserver or upstream Kubernetes alike) may still END a watch
# early -- a clean EOF without any ERROR event, e.g. 0.125 s after its
# initial-events-end BOOKMARK -- so `timeoutSeconds` is only an upper bound
# on a stream's life.  Each type is therefore ALSO proven covered THROUGH the
# cutoff (`settle_through_cutoff_problems`):
#   * its watch was still streaming when the cutoff read returned (the client
#     saw no end of stream before then; an early clean EOF fails closed);
#   * a fresh quorum LIST of the type (no `resourceVersion`, so never a
#     cache read), issued after every watch ended, returned a server revision
#     `rv_post >= rv_cutoff` (and `>= rv_open`), and EVERY object it holds is
#     merged into the type's items -- so an object written at or before the
#     cutoff that still exists is classified even if its watch silently
#     stopped delivering before the cutoff (or a proxy held a dead stream
#     open past it).
# So at the server instant of `rv_cutoff` every watch was open, and each
# type's state at `rv_cutoff` (snapshot + changes since) is known: a write to
# a type whose watch closed before another type's watch opened can never
# pass (that write advances the revision past the earlier watch's window).
# More types than the cap fail closed too.
SETTLE_WATCH_TIMEOUT_S = 10
SETTLE_CUTOFF_DELAY_S = 3.0
SETTLE_CUTOFF_MARGIN_S = 5.0
MAX_SETTLE_WATCHES = 256
INITIAL_EVENTS_END_ANNOTATION = "k8s.io/initial-events-end"


def _rv_int(value: Any) -> int | None:
    text = str(value or "")
    return int(text) if text.isdigit() else None


def settle_cutoff_problems(opens: list[int | None], starts: list[float | None], cutoff_rv: int | None,
                           cutoff_done: float | None, window_s: float, margin_s: float) -> list[str]:
    """Server-side proof that every settle watch was open at the common
    cutoff revision (see `SETTLE_WATCH_TIMEOUT_S`).  `opens[i]` is watch i's
    `initial-events-end` BOOKMARK revision (None: no server evidence it ever
    opened), `starts[i]` its client launch instant (taken BEFORE kubectl
    runs), `cutoff_rv` the revision read while they streamed and
    `cutoff_done` the instant that read returned.  Empty when proven."""
    problems: list[str] = []
    if not opens or len(opens) != len(starts):
        return ["no settle watches to prove a common cutoff"]
    if cutoff_rv is None:
        problems.append("no server cutoff revision was read while the settle watches streamed")
    if any(o is None for o in opens):
        problems.append("a settle watch never returned its server initial-events-end BOOKMARK revision")
    elif cutoff_rv is not None and max(o for o in opens if o is not None) > cutoff_rv:
        problems.append("a settle watch was registered on the server only after the cutoff revision "
                        "(it did not overlap the others)")
    if cutoff_done is None or any(t is None for t in starts):
        problems.append("a settle watch or the cutoff read never launched")
    elif cutoff_done > min(float(t) for t in starts if t is not None) + window_s - margin_s:
        problems.append("the cutoff revision was read too late: the earliest settle watch may already have "
                        "closed on the server")
    return problems


def settle_through_cutoff_problems(finish: float | None, cutoff_done: float | None, rv_open: int | None,
                                   cutoff_rv: int | None, rv_post: int | None) -> list[str]:
    """Per-type proof that the settle covered ONE type THROUGH the common
    cutoff (see `SETTLE_WATCH_TIMEOUT_S`): `finish` is the instant its watch
    call returned (taken AFTER kubectl exited, on the same clock as
    `cutoff_done`, the instant the cutoff read returned), `rv_open` its
    initial-events-end BOOKMARK revision, `cutoff_rv` the cutoff revision and
    `rv_post` the revision of the type's post-cutoff quorum LIST (None: no
    numeric revision).  Empty when proven."""
    problems: list[str] = []
    if finish is None or cutoff_done is None or finish < cutoff_done:
        problems.append("watch ended before the cutoff revision was read (early end of stream); "
                        "it never observed the type through the cutoff")
    if rv_post is None:
        problems.append("post-cutoff LIST returned no server revision")
    elif cutoff_rv is None or rv_post < cutoff_rv:
        problems.append(f"post-cutoff LIST revision {rv_post} is older than the cutoff revision {cutoff_rv}")
    elif rv_open is None or rv_post < rv_open:
        problems.append(f"post-cutoff LIST revision {rv_post} is older than the watch's opening revision {rv_open}")
    return problems


def run_calls_together(calls: list[Callable[[], Any]], launch_clock: Callable[[], float] = time.monotonic
                       ) -> tuple[list[Any], list[float | None], list[float | None], list[str]]:
    """Run every call on its own thread, all released at once by one barrier.
    Returns `(results, launch_instants, finish_instants, errors)` per call
    (`finish_instants[i]`: `launch_clock()` right after call i RETURNED,
    None if it raised or never launched); a call that raised (or never
    launched) has result None and a non-empty error.  Every started thread
    is joined before this returns -- even if the joining thread is
    interrupted -- so no thread (or the subprocess it reaps) outlives it."""
    n = len(calls)
    results: list[Any] = [None] * n
    starts: list[float | None] = [None] * n
    finishes: list[float | None] = [None] * n
    errors: list[str] = ["never launched"] * n
    if not n:
        return results, starts, finishes, errors
    barrier = threading.Barrier(n)

    def work(i: int) -> None:
        try:
            barrier.wait(timeout=60.0)
            starts[i] = launch_clock()
            results[i] = calls[i]()
            finishes[i] = launch_clock()
            errors[i] = ""
        except BaseException as e:  # recorded: the caller fails closed
            results[i] = None
            finishes[i] = None
            errors[i] = type(e).__name__

    started: list[threading.Thread] = []
    try:
        for i in range(n):
            t = threading.Thread(target=work, args=(i,), name=f"rk-opstack-watch-{i}", daemon=True)
            t.start()
            started.append(t)
    finally:
        if len(started) < n:
            barrier.abort()  # releases every started worker (BrokenBarrierError)
        interrupted: BaseException | None = None
        for t in started:
            while t.is_alive():
                try:
                    t.join()
                except BaseException as e:  # keep joining; re-raised once all are done
                    interrupted = interrupted or e
        if interrupted is not None:
            raise interrupted
    return results, starts, finishes, errors


def _obj_key(obj: dict[str, Any]) -> tuple[str, str]:
    """`(uid, resourceVersion)` of one listed / watched object: an exact
    duplicate is merged once; a uid-less object is never deduplicated."""
    md = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    uid = str(md.get("uid") or "")
    return (uid, str(md.get("resourceVersion") or "")) if uid else ("", f"id:{id(obj)}")


def merge_watch_list(events: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], int | None, str]:
    """Fold ONE WatchList stream (`sendInitialEvents=true`) into its type's
    state `{uid: object}`: the initial snapshot (ADDED events up to the
    `initial-events-end` BOOKMARK), then every later ADDED / MODIFIED
    (upsert) and DELETED (remove) in order.  Returns `(state, rv_open,
    problem)`; `rv_open` is the initial-events-end BOOKMARK's revision (None
    without one).  Any ERROR / unknown / uid-less event, a second
    initial-events-end, or a stream without one is a problem (fail closed)."""
    state: dict[str, dict[str, Any]] = {}
    rv_open: int | None = None
    for ev in events:
        etype, obj = ev.get("type"), ev.get("object")
        md = (obj.get("metadata") or {}) if isinstance(obj, dict) else {}
        if etype == "BOOKMARK":
            if (md.get("annotations") or {}).get(INITIAL_EVENTS_END_ANNOTATION) == "true":
                if rv_open is not None:
                    return state, None, "returned a second initial-events-end BOOKMARK"
                rv_open = _rv_int(md.get("resourceVersion"))
                if rv_open is None:
                    return state, None, "returned an initial-events-end BOOKMARK without a numeric resourceVersion"
            continue
        uid = str(md.get("uid") or "")
        if etype not in ("ADDED", "MODIFIED", "DELETED") or not uid or (rv_open is None and etype != "ADDED"):
            code = obj.get("code") if isinstance(obj, dict) else None
            return state, None, f"returned {etype} (code={code})"
        if etype == "DELETED":
            state.pop(uid, None)
        else:
            state[uid] = obj
    if rv_open is None:
        return state, None, "never returned its initial-events-end BOOKMARK (no server-side proof it opened)"
    return state, rv_open, ""


def parse_watch_events(text: str) -> list[dict[str, Any]] | None:
    """Parse a raw watch stream (`kubectl get --raw '<collection>?watch=1...'`:
    back-to-back JSON `WatchEvent` objects).  None when ANY part of it is not
    a `{type, object}` event (fail closed)."""
    dec = json.JSONDecoder()
    out: list[dict[str, Any]] = []
    i, n = 0, len(text or "")
    while True:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            return out
        try:
            ev, i = dec.raw_decode(text, i)
        except ValueError:
            return None
        if not isinstance(ev, dict) or not isinstance(ev.get("type"), str) or not isinstance(ev.get("object"), dict):
            return None
        out.append(ev)


def register_config_redactions(ledger: SecretLedger, kubeconfig: str | None, context: str | None) -> None:
    """Register kubeconfig path variants and context name into the redaction
    ledger so they can never be disclosed in logs or reports."""
    if kubeconfig:
        ledger.add(kubeconfig)
        try:
            expanded = str(Path(kubeconfig).expanduser())
            ledger.add(expanded)
            ledger.add(str(Path(expanded).resolve(strict=False)))
            ledger.add(str(Path(kubeconfig).parent))
        except OSError:
            pass
    if context:
        ledger.add(context)


_KUBECONFIG_SECRET_FIELDS = ("token", "password", "client-key-data", "client-certificate-data", "username")
MAX_KUBECONFIG_BYTES = 1 << 20
# Fields that let a kubeconfig reach the cluster through something other than
# the verified endpoint + static credential: a proxy hop or SNI override on
# the cluster; impersonation, exec / auth-provider plugins or a mutable token
# file on the user.  Their mere presence rejects the kubeconfig.
KUBECONFIG_FORBIDDEN_CLUSTER_KEYS: tuple[str, ...] = ("proxy-url", "tls-server-name")
KUBECONFIG_FORBIDDEN_USER_KEYS: tuple[str, ...] = ("as", "as-groups", "as-uid", "as-user-extra", "exec", "auth-provider", "tokenFile")
_KUBECONFIG_FILE_KEYS = {"cluster": ("certificate-authority",), "user": ("client-certificate", "client-key")}


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise HarnessError(f"kubeconfig repeats key {k!r}; refusing an ambiguous document")
        out[k] = v
    return out


def strict_json_loads(text: str) -> Any:
    """`json.loads` that rejects duplicate object keys (HarnessError)."""
    return json.loads(text, object_pairs_hook=_reject_duplicate_pairs)


_KC_YAML_KEY_RE = re.compile(r'^(?:"((?:[^"\\]|\\.)*)"|\'((?:[^\']|\'\')*)\'|([A-Za-z0-9_][A-Za-z0-9_./-]*))[ \t]*:(?:[ \t]+(.*))?$')


def _kc_yaml_scalar(text: str) -> Any:
    t = text.strip()
    if t.startswith('"'):
        m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"(?:[ \t]+#.*)?', t)
        if not m:
            raise HarnessError("kubeconfig has a malformed double-quoted scalar")
        try:
            return json.loads('"' + m.group(1) + '"')
        except ValueError:
            raise HarnessError("kubeconfig double-quoted scalar uses an unsupported escape") from None
    if t.startswith("'"):
        m = re.fullmatch(r"'((?:[^']|'')*)'(?:[ \t]+#.*)?", t)
        if not m:
            raise HarnessError("kubeconfig has a malformed single-quoted scalar")
        return m.group(1).replace("''", "'")
    t = re.split(r"[ \t]#", t, maxsplit=1)[0].rstrip()
    if t == "{}":
        return {}
    if t == "[]":
        return []
    if t in ("", "~", "null", "Null", "NULL"):
        return None
    if t[0] in "&*!|>%@`{[?,#" or (t[0] == "-" and not re.fullmatch(r"-[0-9][0-9.]*", t)) or ": " in t or t.endswith(":"):
        raise HarnessError("kubeconfig uses an unsupported YAML construct (anchor/alias/tag/flow/block scalar)")
    if t in ("true", "True", "TRUE"):
        return True
    if t in ("false", "False", "FALSE"):
        return False
    return t


def _kc_yaml_key(m: re.Match[str]) -> str:
    if m.group(1) is not None:
        try:
            return json.loads('"' + m.group(1) + '"')
        except ValueError:
            raise HarnessError("kubeconfig key uses an unsupported escape") from None
    if m.group(2) is not None:
        return m.group(2).replace("''", "'")
    return m.group(3)


def _kc_yaml_is_seq_item(s: str) -> bool:
    return s == "-" or s.startswith("- ")


def _kc_yaml_block(lines: list[tuple[int, str]], i: int, ind: int) -> tuple[Any, int]:
    if _kc_yaml_is_seq_item(lines[i][1]):
        return _kc_yaml_seq(lines, i, ind)
    return _kc_yaml_map(lines, i, ind)


def _kc_yaml_map(lines: list[tuple[int, str]], i: int, ind: int) -> tuple[dict[str, Any], int]:
    out: dict[str, Any] = {}
    n = len(lines)
    while i < n:
        li, s = lines[i]
        if li < ind:
            break
        if li > ind or _kc_yaml_is_seq_item(s):
            raise HarnessError("kubeconfig has unexpected indentation")
        m = _KC_YAML_KEY_RE.match(s)
        if not m:
            raise HarnessError("kubeconfig uses an unsupported YAML construct")
        key = _kc_yaml_key(m)
        if key == "<<":
            raise HarnessError("kubeconfig uses a YAML merge key")
        if key in out:
            raise HarnessError(f"kubeconfig repeats key {key!r}; refusing an ambiguous document")
        rest = (m.group(4) or "").strip()
        i += 1
        if not rest or rest.startswith("#"):
            if i < n and lines[i][0] > ind:
                val, i = _kc_yaml_block(lines, i, lines[i][0])
            elif i < n and lines[i][0] == ind and _kc_yaml_is_seq_item(lines[i][1]):
                val, i = _kc_yaml_seq(lines, i, ind)
            else:
                val = None
        else:
            val = _kc_yaml_scalar(rest)
            if i < n and lines[i][0] > ind:
                raise HarnessError("kubeconfig uses a multi-line scalar")
        out[key] = val
    return out, i


def _kc_yaml_seq(lines: list[tuple[int, str]], i: int, ind: int) -> tuple[list[Any], int]:
    out: list[Any] = []
    n = len(lines)
    while i < n:
        li, s = lines[i]
        if li < ind:
            break
        if li > ind:
            raise HarnessError("kubeconfig has unexpected indentation")
        if not _kc_yaml_is_seq_item(s):
            break
        rest = s[1:]
        content = rest.lstrip(" ")
        if not content or content.startswith("#"):
            i += 1
            if i < n and lines[i][0] > ind:
                val, i = _kc_yaml_block(lines, i, lines[i][0])
            else:
                val = None
        elif _kc_yaml_is_seq_item(content):
            raise HarnessError("kubeconfig uses a nested inline sequence")
        elif _KC_YAML_KEY_RE.match(content):
            lines[i] = (ind + 1 + len(rest) - len(content), content)
            val, i = _kc_yaml_map(lines, i, lines[i][0])
        else:
            val = _kc_yaml_scalar(content)
            i += 1
            if i < n and lines[i][0] > ind:
                raise HarnessError("kubeconfig uses a multi-line scalar")
        out.append(val)
    return out, i


def parse_kubeconfig_text(text: str) -> dict[str, Any]:
    """Parse a kubeconfig strictly: JSON (duplicate keys rejected) or the
    plain block-style YAML subset kubectl writes (duplicate keys at ANY level,
    anchors/aliases/tags/merge keys, flow collections, block scalars,
    multi-line scalars and multiple documents are all rejected).  Anything
    this parser cannot read unambiguously fails closed (HarnessError)."""
    if len(text) > MAX_KUBECONFIG_BYTES:
        raise HarnessError("kubeconfig exceeds the size bound")
    if text.lstrip().startswith("{"):
        try:
            doc = strict_json_loads(text)
        except ValueError:
            raise HarnessError("kubeconfig is not valid JSON") from None
    else:
        lines: list[tuple[int, str]] = []
        for raw in text.splitlines():
            body = raw.rstrip()
            stripped = body.lstrip(" ")
            if not stripped or stripped.startswith("#"):
                continue
            if stripped[0] == "\t" or "\t" in body[:len(body) - len(stripped)]:
                raise HarnessError("kubeconfig indents with tabs")
            lines.append((len(body) - len(stripped), stripped))
        if lines and lines[0] == (0, "---"):
            lines = lines[1:]
        if any(ind == 0 and s.startswith(("---", "...", "%")) for ind, s in lines):
            raise HarnessError("kubeconfig holds more than one YAML document or a directive")
        if not lines or lines[0][0] != 0:
            raise HarnessError("kubeconfig is empty or not a mapping")
        try:
            doc, end = _kc_yaml_block(lines, 0, 0)
        except RecursionError:
            raise HarnessError("kubeconfig nesting too deep") from None
        if end != len(lines):
            raise HarnessError("kubeconfig has trailing content")
    if not isinstance(doc, dict):
        raise HarnessError("kubeconfig top level is not a mapping")
    return doc


def _named_entries(doc: dict[str, Any], key: str) -> tuple[dict[str, dict[str, Any]], str]:
    lst = doc.get(key)
    if lst is None:
        return {}, ""
    if not isinstance(lst, list):
        return {}, f"kubeconfig {key} is not a list"
    out: dict[str, dict[str, Any]] = {}
    for e in lst:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str) or not e.get("name"):
            return {}, f"kubeconfig {key} entry lacks a name"
        if e["name"] in out:
            return {}, f"kubeconfig repeats a {key[:-1]} name; refusing an ambiguous document"
        out[e["name"]] = e
    return out, ""


def kubeconfig_entry_problems(cluster: dict[str, Any] | None, user: dict[str, Any] | None) -> list[str]:
    """Forbidden routing / identity fields on the selected cluster and user."""
    problems = []
    cl = (cluster or {}).get("cluster")
    for k in KUBECONFIG_FORBIDDEN_CLUSTER_KEYS:
        if isinstance(cl, dict) and k in cl:
            problems.append(f"kubeconfig cluster sets {k!r} (refused: traffic must go straight to the verified endpoint)")
    us = (user or {}).get("user")
    for k in KUBECONFIG_FORBIDDEN_USER_KEYS:
        if isinstance(us, dict) and k in us:
            problems.append(f"kubeconfig user sets {k!r} (refused: impersonation / credential plugins / token files)")
    return problems


def validate_source_kubeconfig(doc: dict[str, Any], context: str) -> tuple[tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None] | None, str]:
    """Select `context` from a strictly parsed SOURCE kubeconfig and refuse
    it unless the names are unambiguous and the selected cluster/user carry
    no forbidden field.  Returns `((context, cluster, user|None), error)`."""
    tables = {}
    for key in ("contexts", "clusters", "users"):
        tables[key], why = _named_entries(doc, key)
        if why:
            return None, why
    ctx = tables["contexts"].get(context)
    if ctx is None or not isinstance(ctx.get("context"), dict):
        return None, "kubeconfig does not define the selected context"
    cdef = ctx["context"]
    cluster = tables["clusters"].get(str(cdef.get("cluster") or ""))
    if cluster is None or not isinstance(cluster.get("cluster"), dict):
        return None, "kubeconfig context references a missing cluster"
    if not str(cluster["cluster"].get("server") or "").strip():
        return None, "kubeconfig cluster has no server"
    user = None
    if cdef.get("user"):
        user = tables["users"].get(str(cdef["user"]))
        if user is None or not isinstance(user.get("user"), dict):
            return None, "kubeconfig context references a missing user"
    problems = kubeconfig_entry_problems(cluster, user)
    if problems:
        return None, "; ".join(problems)
    return (ctx, cluster, user), ""


def normalized_source_kubeconfig(selected: tuple[dict[str, Any], dict[str, Any], dict[str, Any] | None], context: str,
                                 base_dir: Path) -> dict[str, Any]:
    """The validated selection as a minimal single-context JSON kubeconfig
    (relative certificate/key file references made absolute exactly like
    client-go's `ResolveLocalPaths`: `filepath.Join(base_dir, v)`, a purely
    LEXICAL join + clean -- no symlink is evaluated; the OS follows links only
    when kubectl finally opens the file)."""
    ctx, cluster, user = (copy.deepcopy(x) for x in selected)
    for entry, key in ((cluster, "cluster"), (user, "user")):
        body = (entry or {}).get(key)
        for fk in _KUBECONFIG_FILE_KEYS[key]:
            v = body.get(fk) if isinstance(body, dict) else None
            if isinstance(v, str) and v and not os.path.isabs(v):
                body[fk] = os.path.normpath(os.path.join(str(base_dir), v))
    return {"apiVersion": "v1", "kind": "Config", "current-context": context, "preferences": {},
            "contexts": [ctx], "clusters": [cluster], "users": [user] if user else []}


def _read_kubeconfig_source(path: str) -> str:
    try:
        fd = os.open(str(Path(path).expanduser()), os.O_RDONLY | _O_CLOEXEC)
    except OSError as e:
        raise HarnessError(f"cannot open kubeconfig ({type(e).__name__})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise HarnessError("kubeconfig is not a regular file")
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            total += len(b)
            if total > MAX_KUBECONFIG_BYTES:
                raise HarnessError("kubeconfig exceeds the size bound")
            chunks.append(b)
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise HarnessError("kubeconfig is not UTF-8") from None


def _ledger_kubeconfig(ledger: SecretLedger, doc: Any) -> None:
    """Register every credential, server and name a kubeconfig carries."""
    if not isinstance(doc, dict):
        return
    for key in ("contexts", "clusters", "users"):
        for e in doc.get(key) or [] if isinstance(doc.get(key), list) else []:
            if not isinstance(e, dict):
                continue
            if isinstance(e.get("name"), str):
                ledger.add(e["name"])
            body = e.get(key[:-1])
            if not isinstance(body, dict):
                continue
            for k in _KUBECONFIG_SECRET_FIELDS + ("server",):
                if isinstance(body.get(k), str):
                    ledger.add(body[k])


def validate_kubeconfig_snapshot(doc: Any, context: str) -> tuple[dict[str, Any] | None, str]:
    """Validate a `kubectl config view --minify --flatten --raw` document:
    exactly one context (the pinned one), exactly one cluster with a
    non-empty server, at most one user, and the context references them.
    Returns `(normalized_doc, error)`."""
    if not isinstance(doc, dict):
        return None, "kubeconfig snapshot is not an object"
    ctxs, clusters, users = doc.get("contexts") or [], doc.get("clusters") or [], doc.get("users") or []
    if not (isinstance(ctxs, list) and isinstance(clusters, list) and isinstance(users, list)):
        return None, "kubeconfig snapshot lists are malformed"
    if len(ctxs) != 1 or not isinstance(ctxs[0], dict) or ctxs[0].get("name") != context:
        return None, "kubeconfig snapshot must hold exactly the pinned context"
    if len(clusters) != 1 or not isinstance(clusters[0], dict):
        return None, "kubeconfig snapshot must hold exactly one cluster"
    if len(users) > 1 or (users and not isinstance(users[0], dict)):
        return None, "kubeconfig snapshot must hold at most one user"
    if not isinstance(clusters[0].get("cluster"), dict) or not isinstance(ctxs[0].get("context"), dict):
        return None, "kubeconfig snapshot entries are malformed"
    c = ctxs[0].get("context") or {}
    if c.get("cluster") != clusters[0].get("name"):
        return None, "kubeconfig snapshot context does not reference its cluster"
    if users and c.get("user") != (users[0] or {}).get("name"):
        return None, "kubeconfig snapshot context does not reference its user"
    server = str(((clusters[0].get("cluster") or {}).get("server")) or "").strip()
    if not server:
        return None, "kubeconfig snapshot cluster has no server"
    out = dict(doc)
    out["current-context"] = context
    return out, ""


class Kube:
    """kubectl/helm front-end bound to ONE verified cluster.

    `pin_cluster` reads the SOURCE kubeconfig once (bounded), parses it
    strictly (duplicate keys rejected), refuses forbidden routing / identity
    fields, writes the validated single-context selection into the private
    `0700` run directory and only then lets kubectl look at it: the
    `--minify --flatten --raw` snapshot of THAT private copy is validated
    again and from then on passed (plus the explicit context) to every kubectl
    and helm call, so later edits to the source kubeconfig cannot redirect
    the run.  `verify_pin` re-checks the snapshot digest, server endpoint and
    `kube-system` UID, and runs before EVERY create / delete mutation."""

    SNAPSHOT_NAME = "kubeconfig.json"
    SOURCE_NAME = "kubeconfig-source.json"

    def __init__(self, runner: Callable[..., CmdResult], kubectl: str, helm: str, kubeconfig: str, context: str | None,
                 rundir: PrivateDir | None = None) -> None:
        self.runner, self._kubectl, self._helm = runner, kubectl, helm
        self._kubeconfig = kubeconfig
        self.source_kubeconfig = kubeconfig
        self.context: str | None = context
        self.rundir = rundir
        self.pinned: bool = False
        self.pinned_server: str = ""
        self.pinned_cluster_uid: str = ""
        self.snapshot_path: str = ""
        self._snapshot_digest: str = ""
        self._rebuild_flags()

    def _rebuild_flags(self) -> None:
        self._kc = ["--kubeconfig", self._kubeconfig] + (["--context", self.context] if self.context else [])
        self._hc = ["--kubeconfig", self._kubeconfig] + (["--kube-context", self.context] if self.context else [])

    def kubectl(self, *args: str, input_text: str | None = None, timeout: float = 120.0) -> CmdResult:
        return self.runner([self._kubectl, *self._kc, *args], input_text=input_text, timeout=timeout)

    def helm(self, *args: str, timeout: float = 900.0) -> CmdResult:
        return self.runner([self._helm, *self._hc, *args], timeout=timeout)

    def _resolve_server(self) -> tuple[str, CmdResult]:
        r = self.kubectl("config", "view", "--minify", "-o", "json", timeout=30.0)
        if r.rc != 0:
            return "", r
        try:
            doc = json.loads(r.stdout)
        except ValueError:
            return "", r
        clusters = doc.get("clusters") or []
        server = ""
        if clusters and isinstance(clusters[0], dict):
            server = str(((clusters[0].get("cluster") or {}).get("server")) or "").strip()
        return server, r

    def _resolve_cluster_uid(self) -> tuple[str, CmdResult]:
        obj, r = self.get_json("get", "namespace", "kube-system")
        if obj is None or r.rc != 0:
            return "", r
        uid = str(((obj.get("metadata") or {}).get("uid")) or "").strip()
        return uid, r

    def pin_cluster(self, ledger: SecretLedger) -> tuple[bool, str, str]:
        """Validate the SOURCE kubeconfig, write the selected context into the
        private run directory, snapshot it, then pin the API server endpoint
        and cluster anchor UID (`kube-system` namespace UID) THROUGH the
        snapshot before touching the cluster.  Returns
        `(ok, error_category, detail)`."""
        if self.rundir is None:
            return False, "internal-error", "cluster pin needs a private run directory"
        try:
            src_doc = parse_kubeconfig_text(_read_kubeconfig_source(self.source_kubeconfig))
        except HarnessError as e:
            return False, "kubeconfig-error", f"source kubeconfig rejected: {e}"
        _ledger_kubeconfig(ledger, src_doc)
        if not self.context:
            cur = src_doc.get("current-context")
            if not isinstance(cur, str) or not cur.strip():
                return False, "invalid-context", "cannot resolve current kubeconfig context (category=invalid-context)"
            self.context = cur
            ledger.add(self.context)
        selected, why = validate_source_kubeconfig(src_doc, self.context)
        if selected is None:
            return False, "kubeconfig-error", f"source kubeconfig rejected: {why}"
        src_server = str(selected[1]["cluster"]["server"]).strip()
        try:
            # client-go: relative paths resolve against the directory of the
            # kubeconfig path AS GIVEN (`filepath.Abs`, lexical), never of a
            # symlink's target.
            base = Path(os.path.dirname(os.path.abspath(os.path.expanduser(self.source_kubeconfig))))
            norm = normalized_source_kubeconfig(selected, self.context, base)
            src_path = self.rundir.write(self.SOURCE_NAME, json.dumps(norm, sort_keys=True).encode())
        except (OSError, HarnessError) as e:
            return False, "kubeconfig-error", f"cannot write validated kubeconfig copy ({type(e).__name__})"
        ledger.add(src_path)
        self._kubeconfig = src_path
        self._rebuild_flags()
        r = self.kubectl("config", "view", "--minify", "--flatten", "--raw", "-o", "json", timeout=30.0)
        try:
            raw_doc = strict_json_loads(r.stdout) if r.rc == 0 else None
        except (ValueError, HarnessError):
            raw_doc = None
        if raw_doc is None:
            cat = classify_kube_error(r) if r.rc != 0 else "kubeconfig-error"
            return False, cat, f"cannot snapshot kubeconfig context (category={cat})"
        _ledger_kubeconfig(ledger, raw_doc)
        doc, why = validate_kubeconfig_snapshot(raw_doc, self.context)
        if doc is None:
            return False, "kubeconfig-error", f"kubeconfig snapshot rejected: {why}"
        problems = kubeconfig_entry_problems(doc["clusters"][0], (doc.get("users") or [None])[0])
        if problems:
            return False, "kubeconfig-error", "kubeconfig snapshot rejected: " + "; ".join(problems)
        snap_server = str(doc["clusters"][0]["cluster"]["server"]).strip()
        if snap_server != src_server:
            return False, "kubeconfig-error", "kubeconfig snapshot resolves a different server than the validated source"
        try:
            data = json.dumps(doc, sort_keys=True).encode()
            self.snapshot_path = self.rundir.write(self.SNAPSHOT_NAME, data)
        except (OSError, HarnessError) as e:
            return False, "kubeconfig-error", f"cannot write pinned kubeconfig snapshot ({type(e).__name__})"
        ledger.add(self.snapshot_path)
        self._snapshot_digest = hashlib.sha256(data).hexdigest()
        self._kubeconfig = self.snapshot_path
        self._rebuild_flags()
        server, rs = self._resolve_server()
        if not server:
            cat = classify_kube_error(rs) if rs.rc != 0 else "kubeconfig-error"
            return False, cat, f"cannot resolve server endpoint for context (category={cat})"
        if server != snap_server:
            return False, "kubeconfig-error", "pinned kubeconfig snapshot resolves a different server"
        uid, ru = self._resolve_cluster_uid()
        if not uid:
            cat = classify_kube_error(ru) if ru.rc != 0 else "invalid-response"
            return False, cat, f"cannot read cluster anchor kube-system UID (category={cat})"
        self.pinned_server = server
        self.pinned_cluster_uid = uid
        self.pinned = True
        return True, "", ""

    def verify_pin(self) -> None:
        """Re-verify the snapshot digest, the pinned server endpoint and the
        cluster anchor UID so a kubeconfig edit or cluster redirect mid-run can
        never touch another cluster.  Raises HarnessError on any mismatch."""
        if not self.pinned:
            return
        try:
            if self.rundir is None:
                raise HarnessError("no private run directory")
            got = hashlib.sha256(self.rundir.read(self.SNAPSHOT_NAME)).hexdigest()
        except (OSError, HarnessError):
            raise HarnessError("cluster pin check failed: pinned kubeconfig snapshot unreadable") from None
        if not hmac.compare_digest(got, self._snapshot_digest):
            raise HarnessError("cluster pin mismatch: pinned kubeconfig snapshot changed mid-run; refusing to proceed")
        server, rs = self._resolve_server()
        if not server:
            raise HarnessError(f"cluster pin check failed: cannot resolve server endpoint (category={classify_kube_error(rs)})")
        if server != self.pinned_server:
            raise HarnessError("cluster pin mismatch: kubeconfig server endpoint changed mid-run; refusing to proceed")
        uid, ru = self._resolve_cluster_uid()
        if not uid:
            raise HarnessError(f"cluster pin check failed: cannot read kube-system UID (category={classify_kube_error(ru)})")
        if uid != self.pinned_cluster_uid:
            raise HarnessError("cluster pin mismatch: cluster anchor UID changed mid-run; refusing to proceed")

    def get_json(self, *args: str) -> tuple[Any, CmdResult]:
        r = self.kubectl(*args, "-o", "json")
        if r.rc != 0:
            return None, r
        try:
            return json.loads(r.stdout), r
        except ValueError:
            return None, r

    def raw(self, path: str) -> tuple[Any, CmdResult]:
        r = self.kubectl("get", "--raw", path)
        if r.rc != 0:
            return None, r
        try:
            return json.loads(r.stdout), r
        except ValueError:
            return None, r

    def create_json(self, obj: dict[str, Any], timeout: float = 120.0) -> tuple[dict[str, Any] | None, CmdResult]:
        """Atomic create-only POST (`kubectl create -f - -o json`); never
        adopts a pre-existing object."""
        self._guard_mutation()  # cluster pin re-verified before EVERY create-only POST
        r = self.kubectl("create", "-f", "-", "-o", "json", input_text=json.dumps(obj), timeout=timeout)
        if r.rc != 0:
            return None, r
        try:
            doc = json.loads(r.stdout)
            return (doc if isinstance(doc, dict) else None), r
        except ValueError:
            return None, r

    def delete_with_preconditions(
        self,
        raw_path: str,
        uid: str,
        resource_version: str | None = None,
        propagation_policy: str = "Background",
        timeout: float = 120.0,
    ) -> CmdResult:
        """Issue an API DELETE with `DeleteOptions.preconditions` containing
        the observed UID (and resourceVersion when present) so a replacement or
        mutated object created between read and delete is NEVER deleted."""
        if not uid:
            raise HarnessError(f"refusing unguarded DELETE without UID precondition for {raw_path}")
        self._guard_mutation()  # cluster pin re-verified before EVERY UID-guarded DELETE
        precond: dict[str, str] = {"uid": uid}
        if resource_version:
            precond["resourceVersion"] = resource_version
        body = {
            "apiVersion": "v1",
            "kind": "DeleteOptions",
            "propagationPolicy": propagation_policy,
            "preconditions": precond,
        }
        return self.kubectl("delete", "--raw", raw_path, "-f", "-", input_text=json.dumps(body), timeout=timeout)

    def json_patch(self, resource: str, name: str, namespace: str, ops: list[dict[str, Any]],
                   timeout: float = 120.0) -> CmdResult:
        """RFC 6902 JSON patch of ONE object (`kubectl patch --type=json`).
        Callers lead `ops` with `test` ops on `/metadata/uid` and
        `/metadata/resourceVersion`, so the patch applies only to the exact
        object version they verified (anything else fails the patch)."""
        self._guard_mutation()  # cluster pin re-verified before EVERY patch
        return self.kubectl("patch", resource, name, "-n", namespace, "--type=json", "-p", json.dumps(ops),
                            "-o", "json", timeout=timeout)

    def _guard_mutation(self) -> None:
        if not self.pinned:
            raise HarnessError("refusing cluster mutation before the cluster pin is established")
        self.verify_pin()

    def exists(self, *args: str) -> tuple[Any, bool]:
        """`(obj, True)` when present, `(None, False)` ONLY on a confirmed API
        NotFound for exactly the requested name; anything else raises."""
        if len(args) < 3 or args[0] != "get":
            raise HarnessError("Kube.exists needs `get <resource> <name> ...`")
        obj, r = self.get_json(*args)
        if obj is not None:
            return obj, True
        if is_api_not_found(r, args[2]):
            return None, False
        raise HarnessError(f"kubectl get {' '.join(args)} failed (category={classify_kube_error(r)})")


def wait_until(probe: Callable[[], Any], timeout_s: float, interval_s: float = 2.0,
               clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> Any:
    """Return the first truthy probe() value, or the last value on timeout."""
    deadline = clock() + timeout_s
    last = None
    while True:
        last = probe()
        if last:
            return last
        left = deadline - clock()
        if left <= 0:
            return last
        sleep(min(interval_s, left))


MAX_CHART_BYTES = 32 * 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_cached_chart(path: Path) -> bytes | None:
    """Read a cached chart without following symlinks; None if absent."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | _O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise HarnessError(f"cached chart unreadable or a symlink ({type(e).__name__})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise HarnessError("cached chart is not a regular file")
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            total += len(b)
            if total > MAX_CHART_BYTES:
                raise HarnessError("cached chart exceeds size bound")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _publish_to_cache(cache_dir: Path, name: str, data: bytes) -> None:
    """Best-effort atomic cache population via an exclusive random temp file."""
    try:
        cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(prefix=".rk-opstack-chart-", suffix=".tmp", dir=str(cache_dir))
    except OSError:
        return
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, cache_dir / name)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def ensure_chart(spec: dict[str, Any], cache_dir: Path, offline: bool,
                 fetch: Callable[[str, Path], None] | None = None, *, stage: PrivateDir) -> tuple[Path, str]:
    """Return `(staged_path, sha256)` where `staged_path` is an exclusive 0600
    copy INSIDE the pinned private run directory of exactly the bytes whose
    sha256 was verified against versions.json.  Helm only ever reads that
    staged copy: the shared cache is read once (O_NOFOLLOW) and downloads land
    in the private directory, so no predictable `.partial` / cache path can be
    swapped between verification and use."""
    chart = spec["chart"]
    name = f"{chart['name']}-{chart['version']}.tgz"
    data = _read_cached_chart(cache_dir / name)
    if data is not None:
        got = sha256_bytes(data)
        if not hmac.compare_digest(got, chart["sha256"]):
            raise HarnessError(f"{spec['name']}: cached chart sha256 {got} != pinned {chart['sha256']}")
    else:
        if offline:
            raise HarnessError(f"{spec['name']}: chart not cached and --offline given")
        dl = stage.unique(f"download-{chart['name']}", ".tgz")
        dl_path = stage.create_empty(dl)
        try:
            (fetch or _https_fetch)(chart["url"], Path(dl_path))
        except HarnessError:
            stage.remove(dl)
            raise
        except Exception as e:  # urllib/OSError: structured category only
            stage.remove(dl)
            raise HarnessError(f"{spec['name']}: chart download failed ({type(e).__name__})") from None
        data = stage.read(dl)
        stage.remove(dl)
        got = sha256_bytes(data)
        if not hmac.compare_digest(got, chart["sha256"]):
            raise HarnessError(f"{spec['name']}: downloaded chart sha256 {got} != pinned {chart['sha256']}")
        _publish_to_cache(cache_dir, name, data)
    staged = stage.write(stage.unique(f"chart-{chart['name']}", ".tgz"), data)
    return Path(staged), got


def _https_fetch(url: str, dest: Path) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_CHART_HOSTS:
        raise HarnessError("refusing non-allow-listed chart URL")
    req = urllib.request.Request(url, headers={"User-Agent": "rk-opstack-harness"})
    fd = os.open(str(dest), os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | _O_CLOEXEC)
    total = 0
    with os.fdopen(fd, "wb") as f, urllib.request.urlopen(req, timeout=120) as resp:
        while True:
            chunk = resp.read(1 << 16)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CHART_BYTES:
                raise HarnessError("chart download exceeds size bound")
            f.write(chunk)


_DOC_SEP_RE = re.compile(r"^---[ \t]*(?:#.*)?$", re.M)
_TOP_SCALAR_RE = re.compile(r"^(apiVersion|kind):[ \t]*(.*?)[ \t]*$")
_MANIFEST_KIND_RE = re.compile(r"[A-Z][A-Za-z0-9]{0,62}")
_MANIFEST_API_RE = re.compile(r"(?:[a-z0-9.-]{1,253}/)?v[0-9]+(?:(?:alpha|beta)[0-9]+)?")
_MANIFEST_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._:@-]{0,251}[A-Za-z0-9])?")


def _yaml_scalar(v: str) -> str:
    v = v.strip()
    if " #" in v:
        v = v.split(" #", 1)[0].rstrip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v


def parse_manifest_objects(text: str) -> list[dict[str, str]]:
    """Extract `(apiVersion, kind, metadata.name, metadata.namespace)` from a
    rendered Helm release manifest (`helm get manifest`).  Only the block-style
    YAML Helm renders is accepted; any non-empty document whose identity
    cannot be read unambiguously raises HarnessError (fail closed)."""
    out: list[dict[str, str]] = []
    for doc in _DOC_SEP_RE.split(text or ""):
        lines = [ln.rstrip() for ln in doc.splitlines()]
        body = [ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]
        if not body:
            continue
        top: dict[str, str] = {}
        meta_lines: list[str] = []
        in_meta = False
        meta_seen = 0
        for ln in body:
            if ln[0] not in " \t":
                in_meta = False
                m = _TOP_SCALAR_RE.match(ln)
                if m:
                    if m.group(1) in top:
                        raise HarnessError("release manifest document repeats a top-level key; refusing to interpret it")
                    top[m.group(1)] = _yaml_scalar(m.group(2))
                elif re.match(r"^metadata:[ \t]*$", ln):
                    meta_seen += 1
                    in_meta = True
                elif ln.startswith("metadata:"):
                    raise HarnessError("release manifest uses flow-style metadata; refusing to interpret it")
                continue
            if in_meta:
                meta_lines.append(ln)
        if meta_seen != 1 or not meta_lines:
            raise HarnessError("release manifest document without a single block metadata; refusing to interpret it")
        child_indent = min(len(ln) - len(ln.lstrip(" ")) for ln in meta_lines)
        fields: dict[str, str] = {}
        for ln in meta_lines:
            if len(ln) - len(ln.lstrip(" ")) != child_indent:
                continue
            m = re.match(r"^(name|namespace):[ \t]*(.*)$", ln.strip())
            if m:
                if m.group(1) in fields:
                    raise HarnessError("release manifest metadata repeats name/namespace; refusing to interpret it")
                fields[m.group(1)] = _yaml_scalar(m.group(2))
        kind, name = top.get("kind", ""), fields.get("name", "")
        if not kind or not name or not top.get("apiVersion"):
            raise HarnessError("release manifest document lacks apiVersion/kind/metadata.name; refusing to interpret it")
        ns_val = fields.get("namespace", "")
        if (not _MANIFEST_KIND_RE.fullmatch(kind) or not _MANIFEST_API_RE.fullmatch(top["apiVersion"])
                or not _MANIFEST_NAME_RE.fullmatch(name) or (ns_val and not _MANIFEST_NAME_RE.fullmatch(ns_val))):
            raise HarnessError("release manifest identity is not a plain scalar; refusing to interpret it")
        out.append({"apiVersion": top["apiVersion"], "kind": kind, "name": name, "namespace": fields.get("namespace", "")})
    return out


_KIND_TO_CR: dict[str, str] = {
    "Issuer": "issuers.cert-manager.io",
    "Certificate": "certificates.cert-manager.io",
    "ScaledObject": "scaledobjects.keda.sh",
    "SecretStore": "secretstores.external-secrets.io",
    "ExternalSecret": "externalsecrets.external-secrets.io",
}
# kubectl resource for every kind the harness creates in the workload namespace.
_WORKLOAD_KIND_RESOURCE: dict[str, str] = dict(_KIND_TO_CR, Deployment="deployments.apps", Secret="secrets")


class OperatorStackRun:
    def __init__(self, kube: Kube, versions: dict[str, Any], selected: list[str], run_id: str, ledger: SecretLedger,
                 chart_cache: Path, offline: bool = False, timeout_scale: float = 1.0, soak_s: int = 0,
                 soak_interval_s: float = 60.0, log: Callable[[str], None] | None = None,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 wall: Callable[[], float] = time.time, run_token: str | None = None,
                 rundir: PrivateDir | None = None) -> None:
        self.kube, self.versions, self.selected, self.run_id, self.ledger = kube, versions, selected, run_id, ledger
        self.specs = {o["name"]: o for o in versions["operators"]}
        self.chart_cache, self.offline, self.ts, self.soak_s, self.soak_interval_s = chart_cache, offline, timeout_scale, soak_s, soak_interval_s
        self.clock, self.sleep, self.wall = clock, sleep, wall
        self._log = log or (lambda m: None)
        self.wns = workload_namespace(run_id)
        self.image = versions.get("workload_image", "registry.k8s.io/pause:3.10")
        self.run_token = run_token or make_run_token()
        self.rundir: PrivateDir = rundir or kube.rundir or PrivateDir()
        self.evidence: dict[str, dict[str, Any]] = {}
        self.attempted: list[str] = []
        self.helm_attempted: list[str] = []
        self.installed: list[str] = []
        # namespace -> UID returned by the create-only POST that made it.
        self.namespaces_created: dict[str, str] = {}
        # namespace -> server creationTimestamp (the floor every runtime object
        # inside it must not predate).
        self.ns_created_at: dict[str, float | None] = {}
        # Exact create intents, recorded (under signal deferral) BEFORE each
        # POST; only these identities are ever adopted (by run token) later.
        self.pending_namespaces: set[str] = set()
        self.pending_workloads: set[tuple[str, str, str]] = set()
        self.reconciled_namespaces: list[str] = []
        self.intent_problems: list[str] = []
        # (resource, name) -> exact creation UID of every run-owned workload object.
        self.created_uids: dict[tuple[str, str], str] = {}
        self.ambiguous_creates: set[tuple[str, str]] = set()
        # operator -> {(group, kind, namespace, name): uid} of its release objects right after install.
        self.release_uids: dict[str, dict[tuple[str, str, str, str], str]] = {}
        # operator -> {release record Secret name: uid} right after install.
        self.release_record_uids: dict[str, dict[str, str]] = {}
        # Operators whose install completed a creation-UID snapshot of EVERY release object.
        self.release_complete: set[str] = set()
        # operator -> {(resource, name): uid} of its pinned runtime namespace objects.
        self.runtime_uids: dict[str, dict[tuple[str, str], str]] = {}
        self.tracked_crs: dict[str, list[tuple[str, str, str]]] = {}
        self.drain_failed_ops: set[str] = set()
        self.preserved_ops: set[str] = set()
        self.preserved_namespaces: set[str] = set()
        # API group -> (preferred-first group versions, error) from `/apis`, and
        # groupVersion -> {plural: (namespaced, verbs)} | error from `/apis/<gv>`,
        # both read lazily (once) in teardown for the settle watches.
        self._group_versions: dict[str, list[str]] | None = None
        self._gv_resources: dict[str, dict[str, tuple[bool, frozenset[str]]] | str] = {}
        self.token = secrets.token_urlsafe(24)
        self.ledger.add(self.token)

    def log(self, msg: str) -> None:
        self._log(scrub_text(f"[{GATE}] {msg}", self.ledger))

    def t(self, seconds: float) -> float:
        return seconds * self.ts

    def tsec(self, seconds: float) -> str:
        return f"{max(1, int(self.t(seconds)))}s"

    def ons(self, name: str) -> str:
        return operator_namespace(self.run_id, self.specs[name])

    def _wait(self, probe: Callable[[], Any], timeout: float, interval: float = 2.0) -> Any:
        return wait_until(probe, self.t(timeout), interval, self.clock, self.sleep)

    # ----- setup -----

    def create_namespaces(self) -> None:
        self.kube.verify_pin()
        names = [self.wns] + [self.ons(o) for o in self.selected]
        for n in names:
            # Record the exact creation intent BEFORE the POST (signals
            # deferred while recording): a lost response or a signal
            # mid-request leaves an intent teardown resolves for exactly `n`.
            with SIGNAL_GATE.defer():
                self.pending_namespaces.add(n)
            SIGNAL_GATE.release_pending()
            obj, r = self.kube.create_json(namespace_manifest(n, self.run_id, self.run_token))
            if r.rc != 0 or obj is None:
                if is_api_already_exists(r, n, "namespaces"):
                    self.pending_namespaces.discard(n)  # definitive: it pre-existed, never ours
                    raise HarnessError(f"namespace {n} already exists; refusing to reuse it")
                cat = classify_kube_error(r) if r.rc != 0 else "invalid-response"
                raise HarnessError(f"creating run namespace {n} failed (category={cat})")
            md = obj.get("metadata") or {}
            uid = str(md.get("uid") or "").strip()
            if not uid:
                raise HarnessError(f"created namespace {n} returned no metadata.uid")
            with SIGNAL_GATE.defer():
                self.namespaces_created[n] = uid
                self.ns_created_at[n] = k8s_time(md.get("creationTimestamp"))
                self.pending_namespaces.discard(n)
            SIGNAL_GATE.release_pending()

    def preflight_foreign(self, name: str) -> list[str]:
        spec = self.specs[name]
        found = []
        for crd in spec["crds"]:
            if self.kube.exists("get", "crd", crd)[1]:
                found.append(f"crd/{crd}")
        for w in spec["validating_webhooks"]:
            if self.kube.exists("get", "validatingwebhookconfiguration", w)[1]:
                found.append(f"validatingwebhookconfiguration/{w}")
        for w in spec["mutating_webhooks"]:
            if self.kube.exists("get", "mutatingwebhookconfiguration", w)[1]:
                found.append(f"mutatingwebhookconfiguration/{w}")
        for a in spec["apiservices"]:
            if self.kube.exists("get", "apiservice", a)[1]:
                found.append(f"apiservice/{a}")
        return found

    def install(self, name: str, ev: dict[str, Any]) -> None:
        self.kube.verify_pin()
        spec = self.specs[name]
        path, digest = ensure_chart(spec, self.chart_cache, self.offline, stage=self.rundir)
        try:
            ev["chart"] = {"sha256_ok": True, "sha256": digest, "version": spec["chart"]["version"]}
            foreign = self.preflight_foreign(name)
            ev["preflight"] = {"foreign": foreign}
            if foreign:
                ev["install"] = {"rc": 1, "detail": "skipped: operator already present on the cluster (not ours)"}
                self.log(f"{name}: foreign install detected ({len(foreign)} objects); not touching it")
                return
            # Record attempted release BEFORE invoking helm install so SIGTERM
            # mid-install still triggers status/uninstall reconciliation in teardown.
            self.attempted.append(name)
            self.helm_attempted.append(name)
            values_name = self.rundir.unique(f"values-{spec['short']}", ".json")
            values_path = self.rundir.write(values_name, json.dumps(render_values(spec["values"], self.ons(name))).encode())
            try:
                self.log(f"{name}: helm install {spec['chart']['version']}")
                self.kube.verify_pin()  # cluster pin re-verified right before helm install mutates the cluster
                r = self.kube.helm("install", spec["release"], str(path), "--namespace", self.ons(name), "--values", values_path,
                                   "--wait", "--timeout", self.tsec(600), timeout=self.t(660))
            finally:
                self.rundir.remove(values_name)
        finally:
            self.rundir.remove(path.name)
        if r.rc == 0:
            ev["install"] = {"rc": 0, "detail": "helm install --wait succeeded"}
            self.installed.append(name)
            uids, complete, why = self._snapshot_release_uids(name)
            self._snapshot_runtime_uids(name)
            ev["release_inventory"] = {"objects": len(uids), "complete": complete}
            if not complete:
                ev["error"] = f"release creation-UID snapshot incomplete; the release will be preserved: {why}"
        else:
            cat = classify_helm_error(r)
            ev["install"] = {"rc": r.rc, "category": cat, "detail": f"helm install --wait failed (category={cat})"}

    # ----- release manifest guard -----

    def _release_manifest(self, op: str) -> list[dict[str, str]] | None:
        """Objects in the live release manifest; None if the release is gone."""
        spec = self.specs[op]
        r = self.kube.helm("get", "manifest", spec["release"], "--namespace", self.ons(op), timeout=self.t(60))
        if r.rc != 0:
            if is_helm_release_not_found(r):
                return None
            raise HarnessError(f"helm get manifest failed (category={classify_helm_error(r)})")
        return parse_manifest_objects(r.stdout)

    def _manifest_live(self, op: str, o: dict[str, str]) -> tuple[dict[str, Any] | None, bool, str, tuple[str, str, str, str]]:
        """Look up the live object for one manifest entry by its exact
        (API group, kind) AND (namespace, name).  Returns
        `(obj, present, namespace, key)`; an entry outside the guard inventory
        or a live object of another group/kind raises (fail closed)."""
        group = api_group(o.get("apiVersion", ""))
        info = MANIFEST_KIND_RESOURCE.get((group, o["kind"]))
        if info is None:
            raise HarnessError(f"release manifest {group or 'core'}/{o['kind']} {o['name']} is outside the guard inventory")
        res, _plural, cluster = info
        want_group = resource_group(res)
        ns = "" if cluster else (o["namespace"] or self.ons(op))
        key = (want_group, o["kind"], ns, o["name"])
        args = ("get", res, o["name"]) + (("-n", ns) if ns else ())
        obj, present = self.kube.exists(*args)
        if present and obj is not None and (api_group(str(obj.get("apiVersion") or "")) != want_group or obj.get("kind") != o["kind"]):
            raise HarnessError(f"{o['kind']}/{ns + '/' if ns else ''}{o['name']}: live object group/kind differs from the release manifest")
        return obj, present, ns, key

    def _release_records(self, op: str) -> tuple[dict[str, str], list[str]]:
        """This release's Helm record Secrets (`sh.helm.release.v1.<rel>.vN`,
        type `helm.sh/release.v1`, labels owner=helm,name=<rel>) as
        `{name: uid}`; anything else carrying the selector is a problem."""
        rel, ons = self.specs[op]["release"], self.ons(op)
        lst, r = self.kube.get_json("get", "secrets", "-n", ons, "-l", f"owner=helm,name={rel}")
        if lst is None or r.rc != 0 or not isinstance(lst.get("items"), list):
            raise HarnessError(f"listing release records failed (category={classify_kube_error(r)})")
        out: dict[str, str] = {}
        problems: list[str] = []
        for item in lst["items"]:
            md = (item or {}).get("metadata") or {}
            name, uid, labels = str(md.get("name") or ""), str(md.get("uid") or ""), md.get("labels") or {}
            m = _HELM_RELEASE_RECORD_RE.fullmatch(name)
            if (not m or m.group(1) != rel or item.get("type") != HELM_RELEASE_SECRET_TYPE or not uid
                    or labels.get("owner") != "helm" or labels.get("name") != rel):
                problems.append(f"secret/{ons}/{name}: not a release record of {rel}")
                continue
            out[name] = uid
        return out, problems

    def _snapshot_release_uids(self, op: str) -> tuple[dict[tuple[str, str, str, str], str], bool, str]:
        """Record the creation UID of EVERY release manifest object (and of the
        release record) right after install.  Returns `(uids, complete, why)`;
        an incomplete snapshot means teardown preserves the release."""
        spec = self.specs[op]
        out: dict[tuple[str, str, str, str], str] = {}
        self.release_uids[op] = out
        try:
            objs = self._release_manifest(op)
            if not objs:
                return out, False, "release manifest missing or empty"
            for o in objs:
                obj, present, ns, key = self._manifest_live(op, o)
                uid = str((((obj or {}).get("metadata")) or {}).get("uid") or "")
                where = f"{o['kind']}/{ns + '/' if ns else ''}{o['name']}"
                if not present or not uid:
                    return out, False, f"{where}: not live right after install"
                if not owned_by_run(obj, self.run_id, self.ons(op), spec["release"], self.run_token):
                    return out, False, f"{where}: not owned by this run's release"
                out[key] = uid
            records, problems = self._release_records(op)
            if problems or not records:
                return out, False, "; ".join(problems) or "no release record found"
            self.release_record_uids[op] = records
        except HarnessError as e:
            return out, False, str(e)
        self.release_complete.add(op)
        return out, True, ""

    def _release_guard_problems(self, op: str) -> tuple[list[str], list[tuple[tuple[str, str, str, str], dict[str, Any]]]]:
        """Before removing a release: every object in the release manifest
        that still exists must be owned by THIS release (Helm release-name +
        release-namespace annotations, run token), match its manifest group +
        kind, and carry exactly the post-install creation UID.  Anything else
        (replaced, re-owned, appeared later, unknown group/kind) blocks the
        removal.  Returns `(problems, verified_live_objects)`."""
        spec = self.specs[op]
        objs = self._release_manifest(op)
        if objs is None:
            return [], []
        recorded = self.release_uids.get(op) or {}
        problems: list[str] = []
        live: list[tuple[tuple[str, str, str, str], dict[str, Any]]] = []
        for o in objs:
            try:
                obj, present, ns, key = self._manifest_live(op, o)
            except HarnessError as e:
                problems.append(str(e))
                continue
            where = f"{o['kind']}/{ns + '/' if ns else ''}{o['name']}"
            if not present or obj is None:
                continue
            uid = str(((obj.get("metadata") or {}).get("uid")) or "")
            if not owned_by_run(obj, self.run_id, self.ons(op), spec["release"], self.run_token):
                problems.append(f"{where}: live object is not owned by this run's release")
            elif key not in recorded:
                problems.append(f"{where}: appeared after install (no recorded creation UID)")
            elif recorded[key] != uid:
                problems.append(f"{where}: UID changed since install (object was replaced)")
            else:
                live.append((key, obj))
        return problems, live

    # ----- control-plane surface -----

    def _release_owned_crds(self, op: str) -> list[str]:
        spec = self.specs[op]
        lst, r = self.kube.get_json("get", "crd")
        if lst is None or r.rc != 0:
            raise HarnessError(f"listing CRDs failed (category={classify_kube_error(r)})")
        return sorted(str((i.get("metadata") or {}).get("name") or "") for i in lst.get("items") or []
                      if owned_by_run(i, self.run_id, self.ons(op), spec["release"], self.run_token))

    def collect_surface(self, name: str, ev: dict[str, Any]) -> None:
        spec = self.specs[name]
        ons = self.ons(name)
        rel = spec["release"]
        if spec["crds"]:
            self.kube.kubectl("wait", "--for=condition=Established", "--timeout=" + self.tsec(120),
                              *[f"crd/{c}" for c in spec["crds"]], timeout=self.t(150))
        crds = {}
        for c in spec["crds"]:
            obj, _ = self.kube.get_json("get", "crd", c)
            crds[c] = {"present": obj is not None, "conditions": conditions(obj), "owned": owned_by_run(obj, self.run_id, ons, rel, self.run_token)}
        ev["crds"] = crds
        try:
            owned = self._release_owned_crds(name)
            ev["crd_inventory"] = {"owned": len(owned), "unexpected_owned": sorted(set(owned) - set(spec["crds"]))}
        except HarnessError as e:
            ev["crd_inventory"] = {"error": str(e)}
        for d in spec["deployments"]:
            self.kube.kubectl("rollout", "status", f"deployment/{d}", "-n", ons, "--timeout=" + self.tsec(300), timeout=self.t(330))
        ev["deployments"] = {d: summarize_deployment(self.kube.get_json("get", "deployment", d, "-n", ons)[0]) for d in spec["deployments"]}

        def webhook_state() -> dict[str, Any]:
            cfgs = {}
            for kind, names in (("validating", spec["validating_webhooks"]), ("mutating", spec["mutating_webhooks"])):
                for n in names:
                    obj, _ = self.kube.get_json("get", f"{kind}webhookconfiguration", n)
                    cfgs[f"{kind}/{n}"] = summarize_webhook_config(obj, self.run_id, ons, rel, self.run_token)
            return cfgs

        def all_ca(cfgs: dict[str, Any]) -> bool:
            return all(c.get("present") and c.get("webhooks") and all(w["ca_bundle_len"] > 0 for w in c["webhooks"]) for c in cfgs.values())

        cfgs = self._wait(lambda: (lambda c: c if all_ca(c) else None)(webhook_state()), 180) or webhook_state()
        ev["webhook_configs"] = cfgs

        def apis_state() -> dict[str, Any]:
            out = {}
            for a in spec["apiservices"]:
                obj, _ = self.kube.get_json("get", "apiservice", a)
                s = summarize_apiservice(obj, self.run_id, ons, rel, self.run_token)
                if s.get("present"):
                    group, _, rest = a.partition(".")
                    gv = f"/apis/{rest}/{group}"
                    doc, _ = self.kube.raw(gv)
                    s["discovery_ok"] = isinstance(doc, dict) and doc.get("kind") == "APIResourceList"
                out[a] = s
            return out

        def ready_apis() -> dict[str, Any] | None:
            state = apis_state()
            if all((v.get("conditions") or {}).get("Available") == "True"
                   and v.get("discovery_ok") for v in state.values()):
                return state
            return None

        # An empty mapping can never satisfy the truthiness-based wait.
        apis = (self._wait(ready_apis, 300) or apis_state()) if spec["apiservices"] else {}
        ev["apiservices"] = apis

        services = {w["service"] for c in cfgs.values() for w in c.get("webhooks") or [] if w.get("service")}
        services |= {a["service"] for a in apis.values() if a.get("service")}
        eps = {}
        for svc in sorted(services):
            sns, _, sname = svc.partition("/")
            slices, _ = self.kube.get_json("get", "endpointslices", "-n", sns, "-l", f"kubernetes.io/service-name={sname}")
            eps[svc] = ready_endpoint_count(slices)
        ev["endpoints"] = eps

    def probe_webhook(self, name: str, ev: dict[str, Any]) -> None:
        """Server dry-run of the operator's webhook probe.  Runs AFTER the
        synthetic workloads exist (KEDA's webhook-only rule is a duplicate
        `scaleTargetRef` against the run's own ScaledObject)."""
        spec = self.specs[name]
        m = webhook_probe_manifest(name, self.wns, self.run_id, self.run_token)

        def probe() -> dict[str, Any] | None:
            r = self.kube.kubectl("create", "--dry-run=server", "-f", "-", input_text=json.dumps(m), timeout=self.t(60))
            res = summarize_probe(r, spec["webhook_probe_needle"])
            ev["webhook_probe"] = res
            return res if (res["rc"] != 0 and res["denied_by"]) else None

        self._wait(probe, 120, 3.0)

    # ----- reconciliation -----

    def _adopt_pending(self, res: str, ns: str, obj_name: str) -> bool:
        """Resolve one recorded create intent.  Only the EXACT identity
        `(res, ns, obj_name)` recorded before its POST can be adopted, and only
        if the live object carries this run's labels + unique run token and
        was created no earlier than its namespace.  A confirmed NotFound
        resolves the intent (the POST never landed); a lookup failure raises."""
        pkey = (res, ns, obj_name)
        if pkey not in self.pending_workloads:
            return False
        obj, present = self.kube.exists("get", res, obj_name, "-n", ns)
        if not present or obj is None:
            self.pending_workloads.discard(pkey)
            return False
        uid = str(((obj.get("metadata") or {}).get("uid")) or "")
        if (not uid or not owned_by_run(obj, self.run_id, "", "", self.run_token)
                or not created_at_or_after(obj, self.ns_created_at.get(ns))):
            self.pending_workloads.discard(pkey)  # resolved: present but not ours (never touched)
            return False
        with SIGNAL_GATE.defer():
            self.created_uids[(res, obj_name)] = uid
            self.ambiguous_creates.discard((res, obj_name))
            self.pending_workloads.discard(pkey)
        return True

    def _reconcile_pending_workloads(self) -> list[str]:
        """Resolve every recorded workload create intent; returns the intents
        that could not be resolved (teardown failures)."""
        problems = []
        for res, ns, obj_name in sorted(self.pending_workloads):
            try:
                self._adopt_pending(res, ns, obj_name)
            except HarnessError as e:
                problems.append(f"{res}/{ns}/{obj_name}: create intent unresolved ({e})")
        return problems

    def _create_owned(self, obj: dict[str, Any]) -> tuple[bool, str]:
        """Create-only POST of one run-owned workload object, retaining the
        exact UID the server returned.  An existing same-name object is NEVER
        adopted (only a token-labelled one our own ambiguous POST made)."""
        kind = str(obj.get("kind", ""))
        oname = str((obj.get("metadata") or {}).get("name", ""))
        res = _WORKLOAD_KIND_RESOURCE.get(kind)
        if res is None:
            return False, f"{kind}/{oname}: no create-only mapping"
        key = (res, oname)
        pkey = (res, self.wns, oname)
        why = [f"{kind}/{oname}: create never succeeded"]

        def attempt() -> str | None:
            # Exact create intent recorded BEFORE the POST, signals deferred.
            with SIGNAL_GATE.defer():
                self.pending_workloads.add(pkey)
            SIGNAL_GATE.release_pending()
            doc, r = self.kube.create_json(obj, timeout=self.t(60))
            if doc is not None and r.rc == 0:
                uid = str(((doc.get("metadata") or {}).get("uid")) or "")
                if uid:
                    with SIGNAL_GATE.defer():
                        self.created_uids[key] = uid
                        self.ambiguous_creates.discard(key)
                        self.pending_workloads.discard(pkey)
                    SIGNAL_GATE.release_pending()
                    return "created"
                self.ambiguous_creates.add(key)
                why[0] = f"{kind}/{oname}: create returned no metadata.uid"
                return None
            if is_api_already_exists(r, oname, res):
                if key in self.ambiguous_creates and self._adopt_pending(res, self.wns, oname):
                    return "created"
                self.pending_workloads.discard(pkey)
                why[0] = f"{kind}/{oname} already exists and was not created by this run; refusing to adopt it"
                return "foreign"
            cat = classify_kube_error(r)
            # Not definitive (webhook not serving yet, timeout, ...): a POST may have landed.
            self.ambiguous_creates.add(key)
            why[0] = f"{kind}/{oname}: create failed (category={cat})"
            return None

        result = self._wait(attempt, 120, 3.0)
        return result == "created", ("" if result == "created" else why[0])

    def reconcile(self, name: str, ev: dict[str, Any]) -> None:
        objs = workload_manifests(name, self.wns, self.run_id, self.image, self.token, self.run_token)
        # Track every CR we are about to create so teardown deletes ONLY our
        # explicitly tracked CRs by name + creation-UID precondition (never --all).
        tracked = self.tracked_crs.setdefault(name, [])
        for o in objs:
            cr = _KIND_TO_CR.get(o.get("kind", ""))
            if cr:
                entry = (cr, str(o.get("apiVersion", "")), str((o.get("metadata") or {}).get("name", "")))
                if entry not in tracked:
                    tracked.append(entry)
        self.kube.verify_pin()
        for o in objs:
            if name == "cert-manager" and o.get("kind") == "Certificate":
                why = self._cm_target_secret_guard_problem()
                if why:
                    ev["reconcile"] = {"apply_error": why}
                    return  # no Certificate: cert-manager never issues into anything
            ok, why = self._create_owned(o)
            if not ok:
                ev["reconcile"] = {"apply_error": why}
                return
        if name == "cert-manager":
            ev["reconcile"] = self._reconcile_cert_manager()
        elif name == "keda":
            ev["reconcile"] = self._reconcile_keda()
        elif name == "external-secrets":
            ev["reconcile"] = self._reconcile_eso()

    def _cm_target_secret_guard_problem(self) -> str:
        """Right before the Certificate is created: the live target Secret
        must be EXACTLY the run-created one (creation UID), not Terminating,
        and still carry the run's finalizer -- else the run refuses to create
        the Certificate (cert-manager would issue into whatever Secret holds
        that name).  Returns the refusal reason ('' when guarded)."""
        where = f"Secret/{CM_SECRET}"
        uid = self.created_uids.get(("secrets", CM_SECRET), "")
        try:
            obj, present = self.kube.exists("get", "secret", CM_SECRET, "-n", self.wns)
        except HarnessError as e:
            return f"{where}: cannot verify the run-created target Secret ({e}); refusing to create the Certificate"
        md = (obj or {}).get("metadata") or {}
        if not uid or not present or str(md.get("uid") or "") != uid:
            return f"{where}: not the run-created target Secret (missing or replaced); refusing to create the Certificate"
        if md.get("deletionTimestamp"):
            return f"{where}: the run-created target Secret is being deleted; refusing to create the Certificate"
        if CM_SECRET_FINALIZER not in (md.get("finalizers") or []):
            return f"{where}: lacks the run's {CM_SECRET_FINALIZER} finalizer; refusing to create the Certificate"
        return ""

    def _cond_ready(self, kind: str, obj_name: str, cond: str = "Ready") -> dict[str, Any] | None:
        obj, _ = self.kube.get_json("get", kind, obj_name, "-n", self.wns)
        return obj if conditions(obj).get(cond) == "True" else None

    def _reconcile_cert_manager(self) -> dict[str, Any]:
        issuer = self._wait(lambda: self._cond_ready("issuers.cert-manager.io", CM_ISSUER), 120) or self.kube.get_json("get", "issuers.cert-manager.io", CM_ISSUER, "-n", self.wns)[0]
        cert = self._wait(lambda: self._cond_ready("certificates.cert-manager.io", CM_CERT), 240) or self.kube.get_json("get", "certificates.cert-manager.io", CM_CERT, "-n", self.wns)[0]
        sec, _ = self.kube.get_json("get", "secret", CM_SECRET, "-n", self.wns)
        sec_md = (sec or {}).get("metadata") or {}
        sec_uid = str(sec_md.get("uid") or "")
        # The run's own Secret, and not Terminating (someone deleted it mid-run).
        run_created = (bool(sec_uid) and sec_uid == self.created_uids.get(("secrets", CM_SECRET), "")
                       and not sec_md.get("deletionTimestamp"))
        data = (sec or {}).get("data") or {}

        def dec(k: str) -> str:
            try:
                return base64.b64decode(data.get(k, ""), validate=True).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return ""

        key_pem = dec("tls.key")
        self.ledger.add(key_pem)
        self.ledger.add(data.get("tls.key"))
        crt = dec("tls.crt")
        ca = dec("ca.crt")
        key_check = verify_cert_key_pair(crt, key_pem, workdir=self.rundir)
        return {
            "issuer": summarize_cr(issuer),
            "certificate": dict(summarize_cr(cert), revision=int(((cert or {}).get("status") or {}).get("revision") or 0)),
            "secret": summarize_secret(sec),
            "secret_provenance": {"run_created": run_created, "issued_for_certificate": self._cm_issued_secret_verified(sec, cert)},
            "x509": parse_cert_pem(crt, workdir=self.rundir),
            "key_matches_cert": key_check["valid"],
            "key_error": key_check["error"],
            "key_is_pem_private_key": key_check["valid"],
            "ca_matches_cert": bool(ca) and ca.strip() == crt.strip(),
            "expected": {"cn": CM_CN, "dns": cm_dns_names(self.wns)},
        }

    def _cm_cert_uid(self) -> str:
        return self.created_uids.get((_KIND_TO_CR["Certificate"], CM_CERT), "")

    def _cm_issued_secret_verified(self, sec: dict[str, Any] | None, cert: dict[str, Any] | None) -> bool:
        """Gate evidence that cert-manager issued into the run's OWN target
        Secret for the run's Certificate: the live Certificate is the one the
        run created (creation UID) and the Secret carries cert-manager's
        issued-Secret markers for it.  Never deletion provenance: that is
        the Secret's creation UID alone (`cm_target_secret_manifest`)."""
        cert_uid = self._cm_cert_uid()
        cert_md = (cert or {}).get("metadata") or {}
        if not cert_uid or str(cert_md.get("uid") or "") != cert_uid:
            return False
        return cm_issued_secret_ok(sec, cert_uid)

    def _reconcile_keda(self) -> dict[str, Any]:
        want = KEDA_LOAD_PODS
        so_name = KEDA_SO

        def scaled() -> dict[str, Any] | None:
            dep, _ = self.kube.get_json("get", "deployment", KEDA_TARGET, "-n", self.wns)
            st = summarize_deployment(dep)
            return st if st.get("replicas") == want and st.get("ready") == want else None

        self._wait(scaled, 300, 5.0)
        so, _ = self.kube.get_json("get", "scaledobjects.keda.sh", so_name, "-n", self.wns)
        hpa_name = ((so or {}).get("status") or {}).get("hpaName") or f"keda-hpa-{so_name}"
        hpa, _ = self.kube.get_json("get", "horizontalpodautoscalers.v2.autoscaling", hpa_name, "-n", self.wns)
        hspec = (hpa or {}).get("spec") or {}
        metrics = hspec.get("metrics") or []
        ext = ((metrics[0] if metrics else {}).get("external") or {}).get("metric") or {}
        tref = hspec.get("scaleTargetRef") or {}
        requested_metric = str(ext.get("name") or "")
        ems: dict[str, Any] = {"rc": 1, "requested_metric_name": requested_metric, "items": []}
        if requested_metric:
            sel = ",".join(f"{k}={v}" for k, v in sorted(((ext.get("selector") or {}).get("matchLabels") or {}).items()))
            q = urllib.parse.urlencode({"labelSelector": sel}) if sel else ""
            path = f"/apis/external.metrics.k8s.io/v1beta1/namespaces/{self.wns}/{requested_metric}" + (f"?{q}" if q else "")
            doc, r = self.kube.raw(path)
            ems = {
                "rc": r.rc if doc is not None else 1,
                "requested_metric_name": requested_metric,
                "items": [{"metricName": i.get("metricName", ""), "metric_value": i.get("value")} for i in (doc or {}).get("items") or []],
            }
        dep, _ = self.kube.get_json("get", "deployment", KEDA_TARGET, "-n", self.wns)
        dst = summarize_deployment(dep)
        return {
            "expected_replicas": want,
            "scaledobject": dict(summarize_cr(so), hpa_name=((so or {}).get("status") or {}).get("hpaName", "")),
            "hpa": {
                "present": hpa is not None,
                "name": ((hpa or {}).get("metadata") or {}).get("name", ""),
                "owners": owner_refs(hpa),
                "metric_types": [m.get("type") for m in metrics],
                "metric_name": requested_metric,
                "scale_target": f"{tref.get('kind', '')}/{tref.get('name', '')}",
                "desired": ((hpa or {}).get("status") or {}).get("desiredReplicas"),
            },
            "external_metrics": ems,
            "target": {"spec_replicas": dst.get("replicas"), "ready_replicas": dst.get("ready")},
        }

    def _reconcile_eso(self) -> dict[str, Any]:
        store = self._wait(lambda: self._cond_ready("secretstores.external-secrets.io", ESO_STORE), 120) or self.kube.get_json("get", "secretstores.external-secrets.io", ESO_STORE, "-n", self.wns)[0]
        es = self._wait(lambda: self._cond_ready("externalsecrets.external-secrets.io", ESO_ES), 180) or self.kube.get_json("get", "externalsecrets.external-secrets.io", ESO_ES, "-n", self.wns)[0]
        sec, _ = self.kube.get_json("get", "secret", ESO_TARGET, "-n", self.wns)
        data = (sec or {}).get("data") or {}
        try:
            got = base64.b64decode(data.get(ESO_SECRET_KEY, ""), validate=True)
        except (binascii.Error, ValueError):
            got = b""
        summary = summarize_secret(sec)
        summary["value_matches"] = bool(sec) and hmac.compare_digest(got, self.token.encode())
        return {"store": summarize_cr(store), "externalsecret": summarize_cr(es), "target_secret": summary}

    # ----- soak -----

    def operator_pod_health(self) -> tuple[dict[str, tuple[bool, int]], list[str]]:
        """Poll all installed operator namespaces. Returns `(pods_map, errors)`.
        Every required Deployment must exist with its post-install creation
        UID and `readyReplicas >= spec.replicas`; only Pods owned through the
        controller chain Pod -> ReplicaSet -> that Deployment UID count, and a
        Pod is ready only if Running, every container is ready AND its
        `Ready` condition is True.  Any failed LIST, empty pod list, missing
        or replaced Deployment is recorded in `errors` so the sample is never
        credited."""
        out: dict[str, tuple[bool, int]] = {}
        errors: list[str] = []
        if not self.installed:
            return out, ["no installed operators to monitor"]
        for name in self.installed:
            spec = self.specs[name]
            ons = self.ons(name)
            expected_deps = list(spec["deployments"])
            lists: dict[str, list[dict[str, Any]]] = {}
            for res, label in (("deployments.apps", "deployment"), ("replicasets.apps", "replicaset"), ("pods", "pod")):
                lst, r = self.kube.get_json("get", res, "-n", ons)
                if r.rc != 0 or lst is None or not isinstance(lst.get("items"), list):
                    errors.append(f"{name}: {label} list failed ({classify_kube_error(r)})")
                    break
                lists[res] = [i for i in lst["items"] if isinstance(i, dict)]
            if len(lists) != 3:
                continue
            active = [p for p in lists["pods"] if (p.get("status") or {}).get("phase") != "Succeeded"]
            if not active:
                errors.append(f"{name}: pod list empty (expected {len(expected_deps)} deployments)")
                continue
            recorded = self.release_uids.get(name) or {}
            deps = {str((d.get("metadata") or {}).get("name") or ""): d for d in lists["deployments.apps"]}
            rs_to_dep: dict[str, str] = {}
            for rs in lists["replicasets.apps"]:
                ref = controller_ref(rs)
                rs_uid = str((rs.get("metadata") or {}).get("uid") or "")
                if ref and ref.get("kind") == "Deployment" and rs_uid:
                    rs_to_dep[rs_uid] = str(ref.get("uid") or "")
            pods_by_dep: dict[str, list[dict[str, Any]]] = {}
            for p in active:
                ref = controller_ref(p)
                if ref and ref.get("kind") == "ReplicaSet":
                    dep_uid = rs_to_dep.get(str(ref.get("uid") or ""), "")
                    if dep_uid:
                        pods_by_dep.setdefault(dep_uid, []).append(p)
            for dep in expected_deps:
                d = deps.get(dep)
                if d is None:
                    errors.append(f"{name}/{dep}: deployment missing")
                    continue
                d_uid = str((d.get("metadata") or {}).get("uid") or "")
                if not d_uid or recorded.get(("apps", "Deployment", ons, dep)) != d_uid:
                    errors.append(f"{name}/{dep}: deployment UID does not match the release creation snapshot")
                    continue
                want = (d.get("spec") or {}).get("replicas")
                desired = want if isinstance(want, int) and not isinstance(want, bool) else 1
                ready_n = (d.get("status") or {}).get("readyReplicas") or 0
                if desired < 1:
                    errors.append(f"{name}/{dep}: deployment scaled to {desired} replicas")
                    continue
                if not isinstance(ready_n, int) or ready_n < desired:
                    errors.append(f"{name}/{dep}: {ready_n}/{desired} replicas ready")
                owned_pods = pods_by_dep.get(d_uid, [])
                if len(owned_pods) < desired:
                    errors.append(f"{name}/{dep}: no running pod observed")
                for p in owned_pods:
                    pname = f"{name}/{(p.get('metadata') or {}).get('name') or ''}"
                    st = p.get("status") or {}
                    cs = st.get("containerStatuses") or []
                    ready = (st.get("phase") == "Running" and bool(cs) and all(c.get("ready") is True for c in cs)
                             and conditions(p).get("Ready") == "True")
                    out[pname] = (ready, sum(int(c.get("restartCount") or 0) for c in cs))
        return out, errors

    def soak(self) -> dict[str, Any]:
        if self.soak_s <= 0:
            return {}
        start = self.clock()
        expected_deps = sum(len(self.specs[n]["deployments"]) for n in self.installed)
        base_restarts: dict[str, int] = {}
        samples, failed_samples = 0, 0
        not_ready: list[str] = []
        sample_errors: list[str] = []
        deltas: dict[str, int] = {}
        observed_pods_min: int | None = None
        monitored = list(self.installed)
        last_credit, max_gap = start, 0.0
        while True:
            self.kube.verify_pin()
            cur, errs = self.operator_pod_health()
            if errs:
                failed_samples += 1
                sample_errors.extend(errs)
            else:
                samples += 1
                t_now = self.clock()
                max_gap, last_credit = max(max_gap, t_now - last_credit), t_now
                observed_pods_min = len(cur) if observed_pods_min is None else min(observed_pods_min, len(cur))
                if not base_restarts:
                    base_restarts = {k: restarts for k, (_, restarts) in cur.items()}
                    deltas = {k: 0 for k in cur}
                for k, (ready, restarts) in cur.items():
                    if not ready:
                        not_ready.append(k)
                    base_restarts.setdefault(k, restarts)
                    deltas[k] = max(deltas.get(k, 0), restarts - base_restarts[k])
                for k in base_restarts:
                    if k not in cur:
                        not_ready.append(f"{k} (disappeared)")
            if self.clock() - start >= self.soak_s:
                break
            self.sleep(min(self.soak_interval_s, max(0.0, self.soak_s - (self.clock() - start))))
        end = self.clock()
        max_gap = max(max_gap, end - last_credit)
        return {
            "requested_s": self.soak_s,
            "observed_s": int(end - start),
            "operators": monitored,
            "interval_s": self.soak_interval_s,
            "max_sample_gap_s": round(max_gap, 3),
            "samples": samples,
            "failed_samples": failed_samples,
            "sample_errors": sorted(set(sample_errors))[:50],
            "expected_deployments": expected_deps,
            "observed_pods_min": 0 if observed_pods_min is None else observed_pods_min,
            "not_ready": sorted(set(not_ready))[:50],
            "restarts_delta": deltas,
        }

    # ----- teardown -----

    def teardown(self) -> dict[str, Any]:
        """Run the teardown plan.  The cluster pin (snapshot digest + server +
        kube-system UID) is re-verified before EVERY step; a mismatch halts all
        remaining destructive steps.  Any failed step (non-zero exit, refusal,
        HarnessError or unexpected exception) marks the operator / namespaces
        it guards as preserved, so dependent destructive steps are skipped."""
        steps: list[dict[str, Any]] = []
        leftovers: list[str] = []
        # Resolve every recorded workload create intent first (exact identity
        # + run token only); an unresolved one preserves the workload namespace.
        try:
            self.intent_problems = self._reconcile_pending_workloads()
        except Exception as e:  # never let an unexpected error skip preservation
            self.intent_problems = [f"create intents unresolved ({type(e).__name__})"]
        if self.intent_problems:
            self.preserved_namespaces.add(self.wns)
        for step, op in teardown_plan(self.helm_attempted, self.attempted):
            try:
                self.kube.verify_pin()
            except HarnessError as e:
                detail = scrub_text(f"{e} (halted before {step}[{op}])", self.ledger)
                steps.append({"step": "verify-cluster-pin", "operator": "*", "ok": False, "detail": detail})
                self.log(f"teardown verify-cluster-pin[*]: FAILED {detail}")
                leftovers = ["cluster-pin-mismatch: destructive teardown halted"]
                break
            ok, detail = True, ""
            try:
                if step == STEP_DELETE_CRS:
                    ok, detail = self._td_delete_crs(op)
                elif step == STEP_VERIFY_DRAINED:
                    ok, detail = self._td_verify_drained(op)
                elif step == STEP_HELM_UNINSTALL:
                    ok, detail = self._td_helm_uninstall(op)
                elif step == STEP_DELETE_CLUSTER:
                    ok, detail = self._td_delete_cluster(op)
                elif step == STEP_DELETE_NS:
                    ok, detail = self._td_delete_namespaces()
                elif step == STEP_VERIFY_GONE:
                    leftovers = self._td_leftovers()
                    ok, detail = not leftovers, "no run-owned objects remain" if not leftovers else f"{len(leftovers)} leftovers"
            except HarnessError as e:
                ok, detail = False, str(e)
            except Exception as e:  # never let an unexpected error skip preservation
                ok, detail = False, f"internal error during {step} ({type(e).__name__})"
            if not ok:
                self._preserve_after_failure(step, op)
            steps.append({"step": step, "operator": op, "ok": ok, "detail": scrub_text(detail, self.ledger)})
            self.log(f"teardown {step}[{op}]: {'ok' if ok else 'FAILED'} {detail}")
        return {"steps": steps, "leftovers": leftovers, "reconciled_namespaces": sorted(self.reconciled_namespaces)}

    def _preserve_after_failure(self, step: str, op: str) -> None:
        """A failed safety check halts every destructive step that depends on it."""
        if op == "*" or op not in self.specs:
            return
        if step in (STEP_DELETE_CRS, STEP_VERIFY_DRAINED):
            self.drain_failed_ops.add(op)
            self.preserved_namespaces.update({self.ons(op), self.wns})
        elif step in (STEP_HELM_UNINSTALL, STEP_DELETE_CLUSTER):
            self.preserved_ops.add(op)
            self.preserved_namespaces.add(self.ons(op))

    def _crd_served(self, crd: str) -> bool:
        return self.kube.exists("get", "crd", crd)[1]

    def _wait_gone_uid(self, get_args: tuple[str, ...], uid: str, timeout_s: float) -> bool:
        def gone() -> bool:
            obj, present = self.kube.exists(*get_args)
            if not present or obj is None:
                return True
            return str((obj.get("metadata") or {}).get("uid") or "") != uid

        return bool(self._wait(gone, timeout_s, 2.0))

    def _td_delete_crs(self, op: str) -> tuple[bool, str]:
        spec = self.specs[op]
        ons = self.ons(op)
        tracked = list(reversed(self.tracked_crs.get(op) or []))
        if not tracked:
            return True, "no tracked custom resources to delete"
        problems = []
        deleted = 0
        for cr, api_ver, obj_name in tracked:
            if not self._crd_served(cr):
                continue
            obj, present = self.kube.exists("get", cr, obj_name, "-n", self.wns)
            if not present or obj is None:
                continue
            md = obj.get("metadata") or {}
            live_uid = str(md.get("uid") or "")
            rv = str(md.get("resourceVersion") or "")
            key = (cr, obj_name)
            created_uid = self.created_uids.get(key)
            if not created_uid:
                problems.append(f"{cr}/{obj_name}: not created by this run; refusing to delete")
                self.preserved_namespaces.add(self.wns)
                continue
            if live_uid != created_uid:
                problems.append(f"{cr}/{obj_name}: UID differs from the creation UID (replaced); refusing to delete")
                self.preserved_namespaces.add(self.wns)
                continue
            if not owned_by_run(obj, self.run_id, ons, spec["release"], self.run_token):
                problems.append(f"{cr}/{obj_name}: not owned by this run; refusing to delete")
                self.preserved_namespaces.add(self.wns)
                continue
            path = raw_object_path(api_ver or str(obj.get("apiVersion") or ""), cr.split(".")[0], obj_name, self.wns)
            r = self.kube.delete_with_preconditions(path, created_uid, rv, timeout=self.t(150))
            if r.rc != 0 and not is_api_not_found(r, obj_name):
                problems.append(f"{cr}/{obj_name}: delete failed ({classify_kube_error(r)})")
            else:
                deleted += 1
        return not problems, "; ".join(problems) or f"{deleted} tracked custom resources deleted with creation-UID preconditions while operator still running"

    def _td_verify_drained(self, op: str) -> tuple[bool, str]:
        spec = self.specs[op]
        ons = self.ons(op)
        tracked_names = {(cr, n) for cr, _, n in self.tracked_crs.get(op) or []}

        def remaining() -> list[str]:
            left = []
            for cr in spec["custom_resources"]:
                if not self._crd_served(cr):
                    continue
                lst, r = self.kube.get_json("get", cr, "-n", self.wns)
                if lst is None:
                    left.append(f"{cr}: list failed ({classify_kube_error(r)})")
                    continue
                for item in lst.get("items") or []:
                    md = item.get("metadata") or {}
                    iname = str(md.get("name") or "")
                    if (cr, iname) in tracked_names or owned_by_run(item, self.run_id, ons, spec["release"], self.run_token):
                        left.append(f"{cr}/{iname} finalizers={md.get('finalizers') or []}")
            return left

        drained = self._wait(lambda: not remaining(), 120, 2.0)
        still = [] if drained else remaining()
        if not still:
            return True, "no custom resources (finalizers drained)"
        return False, "finalizers did not drain: " + ", ".join(still[:10])

    def _scan_foreign_crs(self, op: str) -> list[str]:
        """Scan cluster-wide (`--all-namespaces`) across EVERY CRD of `op` --
        the complete pinned inventory plus any CRD the live release owns --
        for any CR this run did not create (exact creation UID, never labels).
        Fails closed on list errors."""
        spec = self.specs[op]
        crds = list(spec["crds"]) + [c for c in self._release_owned_crds(op) if c not in spec["crds"]]
        foreign: list[str] = []
        for crd in crds:
            foreign += self._foreign_instances(crd)
        return foreign

    def _foreign_instances(self, crd: str) -> list[str]:
        """Cluster-wide (`--all-namespaces`) instances of ONE CRD that this
        run did not create (exact creation UID, never labels).  Run right
        before that CRD's own DELETE; fails closed on a list error."""
        if not self._crd_served(crd):
            return []
        created = set(self.created_uids.values())  # exact creation UIDs only, never labels
        lst, r = self.kube.get_json("get", crd, "--all-namespaces")
        if lst is None or r.rc != 0:
            return [f"{crd}: cluster-wide scan failed ({classify_kube_error(r)})"]
        foreign: list[str] = []
        for item in lst.get("items") or []:
            md = item.get("metadata") or {}
            item_ns = str(md.get("namespace") or "")
            item_name = str(md.get("name") or "")
            is_ours = item_ns == self.wns and str(md.get("uid") or "") in created
            if not is_ours:
                where = f"{item_ns}/{item_name}" if item_ns else item_name
                foreign.append(f"{crd}:{where}")
                if item_ns == self.wns:
                    self.preserved_namespaces.add(self.wns)
        return foreign

    def _td_helm_uninstall(self, op: str) -> tuple[bool, str]:
        """Remove a release WITHOUT `helm uninstall` (which deletes by name):
        only a release whose install completed a creation-UID snapshot is
        touched; each verified release object is deleted with its creation UID
        as precondition, then the release record Secret(s) by UID."""
        if op in self.drain_failed_ops:
            return False, f"skipped helm uninstall: finalizers did not drain for {op}; keeping controller/CRDs/namespaces alive for recovery"
        if op in self.preserved_ops:
            return False, f"skipped helm uninstall: preserving {op} controller and CRDs"
        foreign_crs = self._scan_foreign_crs(op)
        if foreign_crs:
            self.preserved_ops.add(op)
            self.preserved_namespaces.add(self.ons(op))
            return False, "refusing helm uninstall (foreign CRs exist outside this run): " + ", ".join(foreign_crs[:10])
        spec = self.specs[op]
        # A release whose record inventory was recorded at install EXISTED:
        # the complete live inventory must equal it BEFORE `helm status` is
        # even asked (a vanished record makes Helm answer `release: not
        # found`, which must never pass for "nothing to remove").
        recorded_records = self.release_record_uids.get(op) or {}
        if recorded_records:
            _live_records, inventory_problems = self._release_record_problems(op)
            if inventory_problems:
                return False, ("refusing helm uninstall (release record inventory changed since install): "
                               + "; ".join(inventory_problems[:10]))
        st = self.kube.helm("status", spec["release"], "--namespace", self.ons(op), timeout=self.t(60))
        if st.rc != 0:
            if is_helm_release_not_found(st) and recorded_records:
                return False, ("refusing helm uninstall: Helm reports the release not found although its release "
                               "records were recorded at install; preserving every release object")
            if is_helm_release_not_found(st):
                return True, "no release present (confirmed not found)"
            return False, f"helm status failed ({classify_helm_error(st)}); cannot confirm release absent"
        if op not in self.release_complete:
            return False, ("preserving release: its install never completed a verified creation-UID snapshot of every "
                           "release object (failed or interrupted install)")
        guard, live = self._release_guard_problems(op)
        if guard:
            return False, "refusing helm uninstall (release objects changed UID/owner since install): " + ", ".join(guard[:10])
        # The COMPLETE release-record inventory is validated BEFORE the first
        # release-object DELETE (a revision recorded after install, e.g. an
        # out-of-band `helm upgrade`, preserves every object of the release),
        # and again right before the records themselves are deleted.
        _records, problems = self._release_record_problems(op)
        if problems:
            return False, "refusing helm uninstall (release record inventory changed since install): " + "; ".join(problems[:10])
        problems = self._uninstall_by_uid(op, live)
        if problems:
            return False, "; ".join(problems[:10])
        problems = self._delete_release_records(op)
        if problems:
            return False, "; ".join(problems[:10])
        st = self.kube.helm("status", spec["release"], "--namespace", self.ons(op), timeout=self.t(60))
        if st.rc != 0 and is_helm_release_not_found(st):
            return True, "release objects deleted by creation UID, then release records deleted by UID"
        return False, f"release still reported after UID-guarded removal (category={classify_helm_error(st) if st.rc else 'present'})"

    def _uninstall_by_uid(self, op: str, live: list[tuple[tuple[str, str, str, str], dict[str, Any]]]) -> list[str]:
        problems: list[str] = []
        recorded = self.release_uids.get(op) or {}
        for key, obj in sorted(live, key=lambda kv: (_UNINSTALL_KIND_ORDER.get(kv[0][1], 5), kv[0])):
            group, kind, ns, name = key
            res, plural, _cluster = MANIFEST_KIND_RESOURCE[(group, kind)]
            uid = recorded[key]
            where = f"{kind}/{ns + '/' if ns else ''}{name}"
            if kind == "CustomResourceDefinition":
                # Deleting a CRD deletes EVERY instance cluster-wide: re-scan
                # its instances IMMEDIATELY before this DELETE (the up-front
                # scan is stale by now) and keep the CRD if anything appeared.
                foreign = self._foreign_instances(name)
                if foreign:
                    self.preserved_namespaces.add(self.ons(op))
                    problems.append(f"{where}: refusing CRD delete (foreign custom resources appeared): " + ", ".join(foreign[:10]))
                    break
            path = raw_object_path(str(obj.get("apiVersion") or ""), plural, name, ns)
            r = self.kube.delete_with_preconditions(path, uid, timeout=self.t(150))
            if r.rc != 0 and not is_api_not_found(r, name):
                problems.append(f"{where}: UID-guarded release delete failed (category={classify_kube_error(r)})")
                break  # stop at the first failure: everything left stays intact for recovery
            if not self._wait_gone_uid(("get", res, name) + (("-n", ns) if ns else ()), uid, 120):
                problems.append(f"{where}: timed out waiting for deletion")
                break
        return problems

    def _release_record_problems(self, op: str) -> tuple[dict[str, str], list[str]]:
        """The COMPLETE live release-record inventory `{name: uid}` must EQUAL
        the complete one recorded at install (non-empty; same names, same
        UIDs, nothing extra, nothing MISSING, nothing malformed).  Comparing
        only the live records would let a recorded revision that vanished
        before the LIST (an empty live map) pass."""
        records, problems = self._release_records(op)
        recorded = self.release_record_uids.get(op) or {}
        ons = self.ons(op)
        if not recorded:
            problems.append(f"secret/{ons}: no release record inventory was recorded at install; refusing to delete")
        problems += [f"secret/{ons}/{name}: release record UID was not recorded at install; refusing to delete"
                     for name, uid in sorted(records.items()) if recorded.get(name) != uid]
        problems += [f"secret/{ons}/{name}: release record recorded at install is missing or replaced; refusing to delete"
                     for name, uid in sorted(recorded.items()) if records.get(name) != uid]
        return records, problems

    def _delete_release_records(self, op: str) -> list[str]:
        records, problems = self._release_record_problems(op)
        ons = self.ons(op)
        if problems:
            return problems  # validate every record before deleting any
        for name, uid in sorted(records.items()):
            r = self.kube.delete_with_preconditions(raw_object_path("v1", "secrets", name, ons), uid, timeout=self.t(60))
            if r.rc != 0 and not is_api_not_found(r, name):
                problems.append(f"secret/{ons}/{name}: release record delete failed (category={classify_kube_error(r)})")
        return problems

    def _owned_cluster_objects(self, op: str) -> list[dict[str, Any]]:
        """List all cluster-scoped resource kinds a chart may create
        (APIServices, Validating/MutatingWebhookConfigurations,
        ClusterRoleBindings, ClusterRoles, CRDs) and return entries tagged with
        strict release-name + release-namespace + run-token ownership."""
        spec = self.specs[op]
        ons = self.ons(op)
        rel = spec["release"]
        seen: set[tuple[str, str]] = set()
        out: list[dict[str, Any]] = []
        for kind in CLUSTER_CLEANUP_KINDS:
            api_ver, plural = CLUSTER_KIND_API[kind]
            lst, r = self.kube.get_json("get", kind)
            if lst is None or r.rc != 0:
                raise HarnessError(f"listing cluster-scoped {kind} failed (category={classify_kube_error(r)})")
            for obj in lst.get("items") or []:
                md = obj.get("metadata") or {}
                name = str(md.get("name") or "")
                if not name or (kind, name) in seen:
                    continue
                seen.add((kind, name))
                out.append({
                    "kind": kind,
                    "name": name,
                    "owned": owned_by_run(obj, self.run_id, ons, rel, self.run_token),
                    "uid": str(md.get("uid") or ""),
                    "rv": str(md.get("resourceVersion") or ""),
                    "api_version": api_ver,
                    "plural": plural,
                })
        return out

    def _td_delete_cluster(self, op: str) -> tuple[bool, str]:
        if op in self.drain_failed_ops:
            return False, f"skipped cluster cleanup: finalizers did not drain for {op}; keeping CRDs/controller alive for recovery"
        if op in self.preserved_ops:
            return False, f"skipped cluster cleanup: preserving {op} CRDs/controller"
        foreign_crs = self._scan_foreign_crs(op)
        if foreign_crs:
            self.preserved_ops.add(op)
            self.preserved_namespaces.add(self.ons(op))
            return False, "refusing CRD/cluster removal (foreign CRs exist outside this run): " + ", ".join(foreign_crs[:10])
        problems, deleted = [], 0
        recorded = set((self.release_uids.get(op) or {}).values())
        order_idx = {k: i for i, k in enumerate(CLUSTER_CLEANUP_KINDS)}
        objs = sorted(self._owned_cluster_objects(op), key=lambda d: (order_idx.get(d["kind"], 99), d["name"]))
        for item in objs:
            if not item.get("owned"):
                continue  # never touch objects this run does not own
            kind, name, uid, rv = item["kind"], item["name"], item["uid"], item["rv"]
            if not uid:
                problems.append(f"{kind}/{name}: missing metadata.uid; refusing unguarded delete")
                continue
            if uid not in recorded:
                problems.append(f"{kind}/{name}: labelled as this release but its UID was never recorded; refusing to delete")
                continue
            if kind == "crd":
                foreign = self._foreign_instances(name)  # fresh per-CRD scan right before its DELETE
                if foreign:
                    self.preserved_ops.add(op)
                    self.preserved_namespaces.add(self.ons(op))
                    problems.append(f"crd/{name}: refusing CRD delete (foreign custom resources appeared): " + ", ".join(foreign[:10]))
                    continue
            path = raw_object_path(item["api_version"], item["plural"], name)
            r = self.kube.delete_with_preconditions(path, uid, rv, timeout=self.t(150))
            if r.rc != 0 and not is_api_not_found(r, name):
                problems.append(f"{kind}/{name}: delete failed ({classify_kube_error(r)})")
                continue
            if not self._wait_gone_uid(("get", kind, name), uid, 120):
                problems.append(f"{kind}/{name}: timed out waiting for deletion")
            else:
                deleted += 1
        return not problems, "; ".join(problems) or f"{deleted} owned cluster-scoped objects removed with UID preconditions"

    # ----- namespace content scan -----

    def _namespaced_resources(self) -> list[str]:
        """Every namespaced API resource the server can list AND delete (i.e.
        everything a namespace deletion would cascade to)."""
        r = self.kube.kubectl("api-resources", "--namespaced=true", "--verbs=list,delete", "-o", "name", timeout=self.t(60))
        if r.rc != 0:
            raise HarnessError(f"namespaced API resource discovery failed (category={classify_kube_error(r)}); refusing namespace deletion")
        names = sorted({ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()})
        if not names:
            raise HarnessError("namespaced API resource discovery returned nothing; refusing namespace deletion")
        return names

    def _scan_namespace_contents(self, ns: str, resources: list[str], op: str | None,
                                 prior: set[str] | None = None,
                                 settle: bool = False) -> tuple[list[tuple[str, dict[str, Any]]], set[str], list[str]]:
        """Classify every object in `ns` (across ALL `resources`) by exact UID,
        never by labels.  Returns `(roots, accepted_uids, foreign)`:
          * roots: objects whose UID this run recorded at creation (workload
            namespace: creation UIDs, incl. the run-created Certificate
            target Secret;
            operator namespace: release objects + pinned runtime objects, the
            latter only if created no earlier than the namespace and owned by
            nothing unverified) -- deleted by UID before the namespace;
          * accepted: roots, API-server defaults (unowned, created with the
            namespace), Events, objects whose EVERY ownerReference is
            accepted, and Endpoints of an accepted Service;
          * foreign: everything else (and every failed list: fail closed).
        `prior` carries the accepted UIDs of an earlier scan of the same
        namespace so dependents of already-deleted roots stay accepted.

        The per-type LISTs are sequential, so on their own they are not one
        point-in-time view (an object created in an already-listed type while
        a later type is listed would be missed).  With `settle` (the final
        scan right before the namespace DELETE) a cluster revision is read
        BEFORE the first LIST and every type is then watched as a WatchList
        not older than that revision CONCURRENTLY with one cutoff-revision
        read (each at its resource's own served group version): each type's
        server snapshot + later changes replace its LIST, and server
        revisions prove every watch was open at the common cutoff revision
        (`settle_cutoff_problems`); a watch that ended before the cutoff read
        returned fails closed, and each type's post-cutoff quorum LIST (at a
        revision >= the cutoff) is merged in (`settle_through_cutoff_problems`),
        so the classified state covers every type through that server
        instant.  A failed / unproven watch or a failed
        revision read fails closed (foreign).  Writes after the
        common window and before the DELETE remain an inherent API race
        (Kubernetes has no conditional namespace delete); the DELETE follows
        immediately."""
        foreign: list[str] = []
        items: list[tuple[str, dict[str, Any]]] = []
        since = ""
        if settle:
            since, why = self._current_revision(ns)
            if why:
                foreign.append(why)
        for res in resources:
            lst, r = self.kube.get_json("get", res, "-n", ns)
            if lst is None or r.rc != 0 or not isinstance(lst.get("items"), list):
                foreign.append(f"{res}: scan failed ({classify_kube_error(r)})")
                continue
            items += [(res, i) for i in lst["items"] if isinstance(i, dict)]
        if settle and since:
            items, problems = self._settle_items(ns, resources, items, since)
            foreign += problems
        floor = self.ns_created_at.get(ns)
        if op is None:
            # Exact creation UIDs only (incl. the run-created Certificate target Secret).
            root_uids = {u for u in self.created_uids.values() if u}
            runtime: dict[tuple[str, str], str] = {}
        else:
            root_uids = {u for u in (self.release_uids.get(op) or {}).values() if u}
            runtime = self.runtime_uids.get(op) or {}
        accepted: set[str] = set(prior or ()) | root_uids
        svc_names: set[str] = {k[3] for k in (self.release_uids.get(op) or {}) if op and k[1] == "Service" and k[2] == ns}
        roots: list[tuple[str, dict[str, Any]]] = []
        pending: list[tuple[str, dict[str, Any], str, str, list[str]]] = []
        for res, item in items:
            md = item.get("metadata") or {}
            name, uid = str(md.get("name") or ""), str(md.get("uid") or "")
            base = res.split(".", 1)[0]
            refs = [str(r.get("uid") or "") for r in md.get("ownerReferences") or [] if isinstance(r, dict)]
            if res in _TRANSIENT_NS_RESOURCES:
                continue
            if (base, name) in _SYSTEM_DEFAULT_NS_OBJECTS and not refs and created_at_or_after(item, floor):
                accepted.add(uid)
                continue
            if uid and uid in root_uids:
                roots.append((res, item))
                if base == "services":
                    svc_names.add(name)
                continue
            pending.append((res, item, uid, name, refs))
        changed = True
        while changed:
            changed = False
            for entry in list(pending):
                res, item, uid, name, refs = entry
                base = res.split(".", 1)[0]
                if bool(uid) and runtime.get((res, name)) == uid and created_at_or_after(item, floor):
                    if not all(r and r in accepted for r in refs):
                        continue  # runtime object owned by something unverified
                    if base == "secrets" and not runtime_secret_markers_ok(name, item):
                        continue  # runtime Secret lost its operator provenance markers
                    roots.append((res, item))
                elif not (refs and all(r and r in accepted for r in refs)) and not (base == "endpoints" and name in svc_names):
                    continue
                accepted.add(uid)
                if base == "services":
                    svc_names.add(name)
                pending.remove(entry)
                changed = True
        foreign += [f"{res}/{name}" for res, _i, _u, name, _r in pending]
        return roots, accepted, foreign

    def _ns_verdict(self, ns: str, resources: list[str], op: str | None,
                    prior: set[str] | None = None,
                    settle: bool = False) -> tuple[list[tuple[str, dict[str, Any]]], set[str], list[str]]:
        roots, accepted, foreign = self._scan_namespace_contents(ns, resources, op, prior, settle)
        return roots, accepted, foreign

    def _group_version_list(self, group: str) -> list[str]:
        """The group versions `/apis` reports for `group`, server-preferred
        first (cached for the whole teardown)."""
        if self._group_versions is None:
            doc, r = self.kube.raw("/apis")
            groups = (doc or {}).get("groups") if isinstance(doc, dict) and doc.get("kind") == "APIGroupList" else None
            if not isinstance(groups, list):
                raise HarnessError(f"API group discovery failed (category={classify_kube_error(r) if r.rc else 'invalid-response'})")
            gvs: dict[str, list[str]] = {}
            for g in groups:
                if not isinstance(g, dict):
                    continue
                name = str(g.get("name") or "")
                pref = str((g.get("preferredVersion") or {}).get("groupVersion") or "")
                listed = [str((v or {}).get("groupVersion") or "") for v in g.get("versions") or [] if isinstance(v, dict)]
                gvs[name] = [gv for gv in dict.fromkeys([pref] + listed) if gv.startswith(name + "/")]
            self._group_versions = gvs
        return self._group_versions.get(group, [])

    def _served_resources(self, gv: str) -> dict[str, tuple[bool, frozenset[str]]]:
        """`/apis/<gv>` discovery: `{plural: (namespaced, verbs)}` of the
        resources that exact group version serves (cached; a failure is
        cached too and raises on every use: fail closed)."""
        if gv not in self._gv_resources:
            doc, r = self.kube.raw(f"/apis/{gv}")
            lst = (doc or {}).get("resources") if isinstance(doc, dict) and doc.get("kind") == "APIResourceList" else None
            if not isinstance(lst, list) or doc.get("groupVersion") != gv:
                self._gv_resources[gv] = f"{gv} discovery failed (category={classify_kube_error(r) if r.rc else 'invalid-response'})"
            else:
                self._gv_resources[gv] = {
                    str(e.get("name")): (e.get("namespaced") is True, frozenset(str(v) for v in e.get("verbs") or []))
                    for e in lst if isinstance(e, dict) and e.get("name") and "/" not in str(e.get("name"))}
        got = self._gv_resources[gv]
        if isinstance(got, str):
            raise HarnessError(got)
        return got

    def _served_group_version(self, res: str) -> str:
        """The group version that ACTUALLY serves the namespaced resource
        `res` (`plural.group`): the server-preferred version if it serves the
        resource, else the first other listed version that does (what
        kubectl's RESTMapper resolves for the LIST), e.g. Gateway API
        `httproutes` -> `v1` but `referencegrants` -> `v1beta1`.  Never the
        group's preferred version for a resource it does not serve."""
        plural, _, group = res.partition(".")
        for gv in self._group_version_list(group):
            entry = self._served_resources(gv).get(plural)
            if entry is None:
                continue
            namespaced, verbs = entry
            if not namespaced or not {"list", "watch"} <= verbs:
                raise HarnessError(f"{res}: {gv} does not serve it as a watchable namespaced resource")
            return gv
        raise HarnessError(f"{res}: no served group version")

    def _collection_path(self, res: str, ns: str) -> str:
        """Raw API path of the namespaced collection `res` (`plural[.group]`)
        at the group version that actually serves THAT resource."""
        plural, _, group = res.partition(".")
        if not group:
            return f"/api/v1/namespaces/{urllib.parse.quote(ns, safe='')}/{plural}"
        gv = self._served_group_version(res)
        return f"/apis/{gv}/namespaces/{urllib.parse.quote(ns, safe='')}/{plural}"

    def _current_revision(self, ns: str) -> tuple[str, str]:
        """A cluster revision read from a fresh (quorum) LIST before the scan
        starts.  Returns `(resourceVersion, error)`."""
        doc, r = self.kube.raw(self._collection_path("configmaps", ns) + "?limit=1")
        rv = str((((doc or {}).get("metadata") or {}).get("resourceVersion")) or "") if isinstance(doc, dict) else ""
        if not rv.isdigit():
            cat = classify_kube_error(r) if r.rc else "invalid-response"
            return "", f"namespace revision read failed ({cat}); cannot prove the scan saw a settled namespace"
        return rv, ""

    def _settle_items(self, ns: str, resources: list[str], items: list[tuple[str, dict[str, Any]]],
                      since: str) -> tuple[list[tuple[str, dict[str, Any]]], list[str]]:
        """Replace every non-transient type's scanned items with its state at
        a COMMON server cutoff revision.  Every type is watched as a WatchList
        not older than `since` (read before the first LIST) CONCURRENTLY
        with one cutoff-revision read (`run_calls_together`); each stream's
        server snapshot + later changes become that type's items, and
        `settle_cutoff_problems` must prove from server revisions that every
        watch was open at the cutoff (see `SETTLE_WATCH_TIMEOUT_S`).  Then
        every type is proven covered THROUGH the cutoff
        (`settle_through_cutoff_problems`): its watch did not end before the
        cutoff read returned, and its post-cutoff quorum LIST (revision >=
        the cutoff) is merged into its items.  Any failed / unproven watch or
        LIST fails closed.  Returns `(items, problems)`."""
        problems: list[str] = []
        q = urllib.parse.urlencode({"watch": "1", "sendInitialEvents": "true", "resourceVersionMatch": "NotOlderThan",
                                    "resourceVersion": since, "allowWatchBookmarks": "true",
                                    "timeoutSeconds": str(SETTLE_WATCH_TIMEOUT_S)})
        watched: list[tuple[str, str]] = []
        for res in resources:
            if res in _TRANSIENT_NS_RESOURCES:
                continue
            try:
                watched.append((res, f"{self._collection_path(res, ns)}?{q}"))
            except HarnessError as e:
                problems.append(f"{res}: {e}; cannot watch for writes during the scan")
        if problems:
            return items, problems
        if len(watched) > MAX_SETTLE_WATCHES:
            return items, [f"{len(watched)} namespaced types exceed the {MAX_SETTLE_WATCHES} "
                           "concurrent settle watches; cannot prove no concurrent write"]
        budget = self.t(60) + SETTLE_WATCH_TIMEOUT_S

        def cutoff() -> tuple[str, str, float]:
            self.sleep(SETTLE_CUTOFF_DELAY_S)  # let every watch register on the server first
            rv, why = self._current_revision(ns)
            return rv, why, self.clock()

        calls: list[Callable[[], Any]] = [lambda url=url: self.kube.kubectl("get", "--raw", url, timeout=budget)
                                          for _res, url in watched]
        results, starts, finishes, errors = run_calls_together(calls + [cutoff], launch_clock=self.clock)
        cut = results[-1] if not errors[-1] and isinstance(results[-1], tuple) else ("", "cutoff read failed", None)
        if cut[1]:
            problems.append(f"settle cutoff: {cut[1]}")
        settled = {res for res, _url in watched}
        merged: list[tuple[str, dict[str, Any]]] = [(res, item) for res, item in items if res not in settled]
        opens: list[int | None] = []
        for (res, _url), r, err in zip(watched, results, errors):
            events = parse_watch_events(r.stdout) if (r is not None and not err and r.rc == 0) else None
            if events is None:
                why = err or (classify_kube_error(r) if r is not None and r.rc else "invalid-response")
                problems.append(f"{res}: watch since the scan began failed ({why}); cannot prove no concurrent write")
                opens.append(None)
                merged += [(rr, item) for rr, item in items if rr == res]  # keep what the LIST saw
                continue
            state, rv_open, why = merge_watch_list(events)
            opens.append(rv_open)
            if why:
                problems.append(f"{res}: watch since the scan began {why}; cannot prove no concurrent write")
                merged += [(rr, item) for rr, item in items if rr == res]
            merged += [(res, obj) for obj in state.values()]
        overlap = settle_cutoff_problems(opens, starts[:-1], _rv_int(cut[0]), cut[2], SETTLE_WATCH_TIMEOUT_S,
                                         SETTLE_CUTOFF_MARGIN_S)
        problems += [f"settle watches: {p}; cannot prove no concurrent write" for p in overlap]
        # Every type is also proven covered THROUGH the cutoff: its watch was
        # still streaming when the cutoff read returned, and a post-cutoff
        # quorum LIST at a revision >= rv_cutoff is merged into its items.
        seen = {(res, _obj_key(item)) for res, item in merged}
        for (res, url), rv_open, finish in zip(watched, opens, finishes):
            post, rv_post, why = self._post_cutoff_list(url.partition("?")[0])
            if why:
                problems.append(f"{res}: post-cutoff LIST {why}; cannot prove no concurrent write")
            merged += [(res, item) for item in post if (res, _obj_key(item)) not in seen]
            problems += [f"{res}: settle {p}; cannot prove no concurrent write"
                         for p in settle_through_cutoff_problems(finish, cut[2], rv_open, _rv_int(cut[0]), rv_post)]
        return merged, problems

    def _post_cutoff_list(self, path: str) -> tuple[list[dict[str, Any]], int | None, str]:
        """A fresh quorum LIST of one namespaced collection (plain GET: no
        `resourceVersion`, so served from storage, never a watch cache) read
        after the settle cutoff.  Returns `(items, rv_post, problem)`."""
        doc, r = self.kube.raw(path)
        lst = doc.get("items") if isinstance(doc, dict) else None
        items = [i for i in lst if isinstance(i, dict)] if isinstance(lst, list) else []
        md = doc.get("metadata") if isinstance(doc, dict) else None
        rv_post = _rv_int(md.get("resourceVersion")) if isinstance(md, dict) else None
        if not isinstance(lst, list) or rv_post is None:
            return items, None, f"failed (category={classify_kube_error(r) if r.rc else 'invalid-response'})"
        return items, rv_post, ""

    def _purge_namespace(self, ns: str, resources: list[str], op: str | None) -> tuple[bool, str]:
        """Scan `ns` IMMEDIATELY before deleting it: refuse if anything is
        unverified, delete every verified root object by creation UID, then
        re-scan and refuse if anything unverified appeared meanwhile.

        A pinned runtime object's provenance is its CONTENT as observed by
        the scan (operator markers, no unverified ownerReference), so its
        DELETE carries both the UID AND the exact resourceVersion observed
        there: if it changed in between (a marker removed, an unrelated
        ownerReference added, ...) the API server answers 409 Conflict and
        the object -- and its namespace -- is preserved."""
        roots, accepted, foreign = self._ns_verdict(ns, resources, op)
        if foreign:
            return False, "foreign or unverified objects present: " + ", ".join(foreign[:10])
        runtime = (self.runtime_uids.get(op) or {}) if op is not None else {}
        for res, item in roots:
            md = item.get("metadata") or {}
            name, uid = str(md.get("name") or ""), str(md.get("uid") or "")
            api_ver = str(item.get("apiVersion") or "")
            if api_group(api_ver) != resource_group(res) or not uid:
                return False, f"{res}/{name}: apiVersion does not match the listed resource; refusing to delete"
            if op is None and res == "secrets" and name == CM_SECRET and uid == self.created_uids.get(("secrets", CM_SECRET)):
                why = self._release_cm_secret_guard(ns, item)
                if why:
                    return False, why
            rv: str | None = None
            if runtime.get((res, name)) == uid:
                rv = str(md.get("resourceVersion") or "")
                if not rv:
                    return False, f"{res}/{name}: no resourceVersion observed with its provenance; refusing to delete"
            r = self.kube.delete_with_preconditions(raw_object_path(api_ver, res.split(".", 1)[0], name, ns), uid, rv,
                                                    timeout=self.t(150))
            if r.rc != 0 and is_api_conflict(r):
                return False, (f"{res}/{name}: modified since its provenance was verified (409 Conflict on the "
                               "UID + resourceVersion precondition); preserving it")
            if r.rc != 0 and not is_api_not_found(r, name):
                return False, f"{res}/{name}: UID-guarded delete failed (category={classify_kube_error(r)})"
        _roots, _acc, foreign = self._ns_verdict(ns, resources, op, accepted, settle=True)
        if foreign:
            return False, "unverified objects appeared before namespace deletion: " + ", ".join(foreign[:10])
        return True, ""

    def _release_cm_secret_guard(self, ns: str, item: dict[str, Any]) -> str:
        """Remove the run's finalizer from the run-created target Secret
        (`item`, as just scanned) -- ONLY once the run's Certificate is gone
        (cert-manager can no longer issue into it), and only from that exact
        object version: the JSON patch `test`s its uid, resourceVersion and
        the finalizer entry, so a changed / replaced Secret fails the patch
        and is preserved.  Returns the refusal reason ('' when released or
        already absent)."""
        md = item.get("metadata") or {}
        fins = [str(f) for f in md.get("finalizers") or []]
        if CM_SECRET_FINALIZER not in fins:
            return ""
        crd = "certificates.cert-manager.io"
        if self._crd_served(crd) and self.kube.exists("get", crd, CM_CERT, "-n", ns)[1]:
            return (f"secrets/{CM_SECRET}: the run's Certificate still exists; keeping the {CM_SECRET_FINALIZER} "
                    "finalizer (cert-manager could still issue into the Secret)")
        uid, rv = str(md.get("uid") or ""), str(md.get("resourceVersion") or "")
        if not uid or not rv:
            return f"secrets/{CM_SECRET}: no uid / resourceVersion observed; refusing to remove its finalizer"
        idx = fins.index(CM_SECRET_FINALIZER)
        ops = [{"op": "test", "path": "/metadata/uid", "value": uid},
               {"op": "test", "path": "/metadata/resourceVersion", "value": rv},
               {"op": "test", "path": f"/metadata/finalizers/{idx}", "value": CM_SECRET_FINALIZER},
               {"op": "remove", "path": f"/metadata/finalizers/{idx}"}]
        r = self.kube.json_patch("secrets", CM_SECRET, ns, ops, timeout=self.t(60))
        if r.rc != 0 and not is_api_not_found(r, CM_SECRET):
            return (f"secrets/{CM_SECRET}: finalizer removal failed (uid + resourceVersion guarded; "
                    f"category={classify_kube_error(r)}); preserving it")
        return ""

    def _reconcile_pending_namespaces(self) -> list[str]:
        """Resolve every recorded namespace create intent: adopt ONLY an exact
        pending name that carries this run's labels + unique run token; a
        confirmed NotFound resolves the intent.  Returns unresolved intents."""
        problems: list[str] = []
        for n in sorted(self.pending_namespaces):
            try:
                obj, present = self.kube.exists("get", "namespace", n)
            except HarnessError as e:
                problems.append(f"namespace/{n}: create intent unresolved ({e})")
                continue
            md = (obj or {}).get("metadata") or {}
            uid = str(md.get("uid") or "")
            if present and uid and n not in self.namespaces_created and namespace_owned(obj, self.run_id, self.run_token):
                with SIGNAL_GATE.defer():
                    self.namespaces_created[n] = uid
                    self.ns_created_at[n] = k8s_time(md.get("creationTimestamp"))
                    self.reconciled_namespaces.append(n)
            self.pending_namespaces.discard(n)
        return problems

    def _op_for_namespace(self, ns: str) -> str | None:
        return next((o for o in self.specs if ns == self.ons(o)), None)

    def _td_delete_namespaces(self) -> tuple[bool, str]:
        problems = self._reconcile_pending_namespaces()
        if self.intent_problems:
            self.preserved_namespaces.add(self.wns)
            problems += self.intent_problems
        if not self.namespaces_created:
            return not problems, "; ".join(problems) or "no run namespaces created"
        deleted = 0
        resources: list[str] | None = None
        for name, created_uid in list(self.namespaces_created.items()):
            if name in self.preserved_namespaces:
                problems.append(f"preserved namespace/{name} for recovery")
                continue
            obj, present = self.kube.exists("get", "namespace", name)
            if not present or obj is None:
                continue
            if not namespace_owned(obj, self.run_id, self.run_token):
                problems.append(f"namespace/{name}: ownership labels do not match this run; refusing delete")
                continue
            md = obj.get("metadata") or {}
            live_uid = str(md.get("uid") or "")
            if live_uid != created_uid:
                problems.append(f"namespace/{name}: UID mismatch (replaced since creation); refusing delete")
                continue
            if resources is None:
                resources = self._namespaced_resources()
            # Scanned IMMEDIATELY before this namespace's own deletion.
            ok, why = self._purge_namespace(name, resources, None if name == self.wns else self._op_for_namespace(name))
            if not ok:
                self.preserved_namespaces.add(name)
                problems.append(f"preserved namespace/{name} ({why})")
                continue
            rv = str(md.get("resourceVersion") or "")
            r = self.kube.delete_with_preconditions(raw_object_path("v1", "namespaces", name), created_uid, rv, timeout=self.t(330))
            if r.rc != 0 and not is_api_not_found(r, name):
                problems.append(f"namespace/{name}: delete failed ({classify_kube_error(r)})")
                continue
            if not self._wait_gone_uid(("get", "namespace", name), created_uid, 300):
                problems.append(f"namespace/{name}: timed out waiting for deletion")
            else:
                deleted += 1
        return not problems, "; ".join(problems) or f"deleted {deleted} created run namespaces with UID preconditions"

    def _cm_lease_leftovers(self) -> list[str]:
        """cert-manager leader-election Leases must live in the run's operator
        namespace; one in kube-system created during this run is a leftover."""
        if "cert-manager" not in self.helm_attempted:
            return []
        floors = [t for t in self.ns_created_at.values() if t is not None]
        floor = min(floors) if floors else None
        lst, r = self.kube.get_json("get", "leases.coordination.k8s.io", "-n", "kube-system")
        if lst is None or r.rc != 0 or not isinstance(lst.get("items"), list):
            return [f"lease/kube-system: scan failed ({classify_kube_error(r)})"]
        out = []
        for item in lst["items"]:
            name = str(((item or {}).get("metadata") or {}).get("name") or "")
            if name not in CM_LEADER_LEASES:
                continue
            ts = k8s_time(((item or {}).get("metadata") or {}).get("creationTimestamp"))
            if ts is None or floor is None or ts >= floor:
                out.append(f"lease/kube-system/{name} (cert-manager leader election escaped the run namespace)")
        return out

    def _td_leftovers(self) -> list[str]:
        left = [f"unresolved {p}" for p in self._reconcile_pending_namespaces()]
        left += [f"unresolved {p}" for p in self.intent_problems]
        for name, created_uid in self.namespaces_created.items():
            obj, present = self.kube.exists("get", "namespace", name)
            if present and obj is not None:
                live_uid = str((obj.get("metadata") or {}).get("uid") or "")
                if live_uid == created_uid:
                    left.append(f"namespace/{name}")
        for op in self.attempted:
            for item in self._owned_cluster_objects(op):
                if item.get("owned"):
                    left.append(f"{item['kind']}/{item['name']}")
        left += self._cm_lease_leftovers()
        return left

    def _snapshot_runtime_uids(self, op: str) -> None:
        """Record the UID of every pinned runtime object the operator created
        in its namespace (no earlier than the namespace itself): right after
        install and again after the webhook probe.  A recorded UID is never
        overwritten (a later replacement stays unverified)."""
        ons = self.ons(op)
        out = self.runtime_uids.setdefault(op, {})
        for ro in self.specs[op]["runtime_namespace_objects"]:
            res, _, name = ro.partition("/")
            if (res, name) in out:
                continue
            obj, present = self.kube.exists("get", res, name, "-n", ons)
            uid = str(((obj or {}).get("metadata") or {}).get("uid") or "")
            if present and uid and created_at_or_after(obj, self.ns_created_at.get(ons)):
                if res == "secrets" and not self._runtime_secret_verified(op, name, obj):
                    continue  # no positive operator provenance: never recorded, stays foreign
                out[(res, name)] = uid

    def _runtime_secret_verified(self, op: str, name: str, obj: dict[str, Any]) -> bool:
        """A runtime Secret is recorded only with positive provenance: every
        pinned marker, no ownerReference at all, and created no earlier than
        its creating release Deployment (verified by its install-time UID)."""
        prov = RUNTIME_SECRET_PROVENANCE.get(name)
        if prov is None or not runtime_secret_markers_ok(name, obj) or ((obj.get("metadata") or {}).get("ownerReferences") or []):
            return False
        ons = self.ons(op)
        dep_uid = (self.release_uids.get(op) or {}).get(("apps", "Deployment", ons, prov["creator"]), "")
        dep, present = self.kube.exists("get", "deployments.apps", prov["creator"], "-n", ons)
        dep_md = (dep or {}).get("metadata") or {}
        if not present or not dep_uid or str(dep_md.get("uid") or "") != dep_uid:
            return False
        return created_at_or_after(obj, k8s_time(dep_md.get("creationTimestamp")))

    # ----- driver -----

    def run_operators(self) -> None:
        self.create_namespaces()
        for name in self.selected:
            ev = self.evidence.setdefault(name, {})
            try:
                self.install(name, ev)
                if name in self.installed and ev.get("install", {}).get("rc") == 0:
                    self.collect_surface(name, ev)
                    self.reconcile(name, ev)
                    self.probe_webhook(name, ev)
                    self._snapshot_runtime_uids(name)
            except HarnessError as e:
                ev.setdefault("chart", {"sha256_ok": False})
                ev.setdefault("install", {"rc": 1, "detail": str(e)})
                ev["error"] = str(e)
                self.log(f"{name}: {e}")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def build_report(run: OperatorStackRun | None, identity: dict[str, Any], configured: list[str], selected: list[str],
                 teardown: dict[str, Any] | None, soak: dict[str, Any] | None, started: float, now: float,
                 error: str = "", *, using_default_versions: bool = True, signals: list[int] | None = None) -> dict[str, Any]:
    sig_list = list(signals or [])
    if sig_list and not error:
        error = f"interrupted by signal {sig_list[0]}"
    ops: dict[str, Any] = {}
    op_checks: dict[str, list[dict[str, Any]]] = {}
    all_checks: list[dict[str, Any]] = []
    specs = {s["name"]: s for s in (run.versions["operators"] if run else [])}
    for name in selected:
        if run is None or name not in run.evidence:
            continue
        spec = specs[name]
        checks = eval_operator(spec, run.evidence[name], operator_namespace(run.run_id, spec), now)
        op_checks[name] = checks
        all_checks += checks
        ops[name] = {"chart": {"version": spec["chart"]["version"], "sha256": spec["chart"]["sha256"]},
                     "ok": all(c["ok"] for c in checks), "checks": checks, "evidence": run.evidence[name]}
    soak_check = eval_soak(soak)
    if soak_check:
        all_checks.append(soak_check)
    td_check = eval_teardown(teardown) if teardown is not None else None
    if td_check:
        all_checks.append(td_check)
    if error:
        all_checks.append(_check("harness/no-fatal-error", False, error))
    if not selected:
        all_checks.append(_check("harness/operators-selected", False, "no operators selected"))
    counts, reasons = compute_gate(
        identity, configured, selected, all_checks,
        using_default_versions=using_default_versions,
        signal_received=bool(sig_list),
    )
    if run is not None and any(n not in run.evidence for n in selected):
        counts = False
        reasons.append("not every selected operator was exercised")
    criteria = exit_criteria_coverage(selected, op_checks, soak_check, soak)
    return {
        "schema": REPORT_SCHEMA,
        "gate": GATE,
        "scope": "public-synthetic-operators",
        "run_id": run.run_id if run else "",
        "started_at": _iso(started),
        "finished_at": _iso(now),
        "python_optimize": sys.flags.optimize,
        "using_default_versions": bool(using_default_versions),
        "signals": sig_list,
        "target": {
            "identity": identity["version"],
            "is_rustkube": identity["is_rustkube"],
            "allow_control": identity["allow_control"],
            "cluster_pinned": bool(identity.get("cluster_pinned")),
        },
        "operators_configured": configured,
        "operators_selected": selected,
        "operators": ops,
        "soak": soak or {},
        "teardown": dict(teardown or {}, check=td_check),
        "ok": all(c["ok"] for c in all_checks) and bool(all_checks) and not sig_list and not error and bool(selected),
        "counts_for_gate": counts,
        "counts_for_gate_reasons": reasons,
        "error": error,
        "exit_criteria": criteria,
        "graph_node_complete": all(c["covered"] and c["ok"] for c in criteria),
    }


_PUBLISH_SIGNALS: tuple[int, ...] = (signal.SIGINT, signal.SIGTERM)
# Test seam: called inside the blocked-signal commit window, just before the
# pending-signal check.
PUBLISH_HOOK: Callable[[], None] | None = None


def _fsync_dir(fd: int) -> None:
    os.fsync(fd)


def _write_temp_report(pfd: int, report: dict[str, Any]) -> str:
    """Exclusive 0600 temp file next to the destination (through the pinned
    parent fd), fully written and fsynced; returns its name."""
    name = f".rk-opstack-report-{secrets.token_hex(8)}.tmp"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _O_CLOEXEC, 0o600, dir_fd=pfd)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        _discard_temp(pfd, name)
        raise
    return name


def _discard_temp(pfd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=pfd)
    except FileNotFoundError:
        pass


def _retract_report(pfd: int, name: str) -> None:
    """Remove a committed report whose directory entry could not be made
    durable; a failed retraction is surfaced, never ignored."""
    try:
        os.unlink(name, dir_fd=pfd)
        _fsync_dir(pfd)
    except OSError as e:
        raise HarnessError(f"report directory fsync failed and retracting the published report FAILED ({type(e).__name__})") from None


def _commit_report(pfd: int, tmp: str, name: str) -> None:
    """The single commit point: rename over the destination and fsync the
    directory, both through the pinned parent fd."""
    os.replace(tmp, name, src_dir_fd=pfd, dst_dir_fd=pfd)
    try:
        _fsync_dir(pfd)
    except OSError as e:
        _retract_report(pfd, name)
        raise HarnessError(f"report directory fsync failed ({type(e).__name__}); the published report was retracted") from None


def publish_report(path: Path, build: Callable[[list[int]], dict[str, Any]], gate: SignalGate) -> dict[str, Any]:
    """Atomically publish `build(signals)` at `path`.  The commit (`os.replace`
    + directory fsync) runs with SIGINT/SIGTERM blocked; signals that arrived
    while building/writing (recorded by the gate) or are pending in the
    blocked window are checked BEFORE the rename: the temp file is then
    discarded and the report rebuilt ONCE with the signal (an interrupted
    FAIL).  Signals after the commit are absorbed.  Returns the published
    report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    pfd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY | _O_CLOEXEC)
    try:
        retried = False
        while True:
            seen = len(gate.received)
            final = build(list(gate.received))
            tmp = _write_temp_report(pfd, final)
            old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, _PUBLISH_SIGNALS)
            try:
                if PUBLISH_HOOK is not None:
                    PUBLISH_HOOK()
                pending = (len(gate.received) != seen) or bool(signal.sigpending() & set(_PUBLISH_SIGNALS))
                if pending and not retried:
                    _discard_temp(pfd, tmp)
                    retried = True
                    continue  # unblocking delivers the pending signal to the gate, then rebuild
                _commit_report(pfd, tmp, path.name)
                return final
            except BaseException:
                _discard_temp(pfd, tmp)
                raise
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    finally:
        os.close(pfd)


def write_report(path: Path, report: dict[str, Any]) -> None:
    """Atomic publication of a fixed report (no signal re-check)."""
    publish_report(path, lambda _sigs: report, SignalGate())


class _ArgParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise UsageError(message)


def _load_rc_hook() -> Any:
    import importlib.util
    hp = Path(__file__).resolve().parents[1] / "release-candidate" / "hook.py"
    spec = importlib.util.spec_from_file_location("rk_rc_hook", hp)
    if spec is None or spec.loader is None:
        raise HarnessError(f"cannot load RC hook at {hp}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_arg_parser() -> argparse.ArgumentParser:
    p = _ArgParser(prog="test_operator_stack.py", description=f"{GATE}: public multi-operator qualification",
                   allow_abbrev=False)
    p.add_argument("--kubeconfig", help="kubeconfig for the staging RustKube cluster (snapshotted privately; never reported)")
    p.add_argument("--context", default=None, help="kubeconfig context (never reported)")
    p.add_argument("--operators", default=None, help="comma-separated subset (default: all configured; a subset never counts)")
    p.add_argument("--allow-control", action="store_true", help="permit a non-RustKube target; report counts_for_gate=false")
    p.add_argument("--versions", default=str(DEFAULT_VERSIONS_PATH))
    p.add_argument("--report-out", default=None, help="write the scrubbed JSON report here (mode 0600, atomic)")
    p.add_argument("--rc", default=None, help="Policy-18 RC manifest.json: verify manifest/binaries and record result")
    p.add_argument("--rc-bin-dir", default=None, help="Optional staged binary directory to verify against --rc")
    p.add_argument("--kubectl", default="kubectl")
    p.add_argument("--helm", default="helm")
    p.add_argument("--chart-cache", default=str(Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "rk-opstack" / "charts"))
    p.add_argument("--offline", action="store_true", help="only use already-cached, checksum-verified charts")
    p.add_argument("--run-id", default=None, help="[a-z0-9]{4,12}; default random")
    p.add_argument("--timeout-scale", type=float, default=1.0)
    p.add_argument("--soak-seconds", type=int, default=0)
    p.add_argument("--soak-interval", type=float, default=60.0)
    p.add_argument("--plan-only", action="store_true", help="validate pins and print the run/teardown plan; no cluster contact")
    return p


def parse_args(argv: list[str]) -> argparse.Namespace:
    a = build_arg_parser().parse_args(argv)
    if not a.plan_only and not a.kubeconfig:
        raise UsageError("--kubeconfig is required (unless --plan-only)")
    if a.plan_only and a.report_out:
        raise UsageError("--plan-only never publishes a report; drop --report-out")
    if a.rc_bin_dir and not a.rc:
        raise UsageError("--rc-bin-dir requires --rc")
    if not (a.timeout_scale > 0 and a.soak_seconds >= 0 and 0 < a.soak_interval <= SOAK_MAX_SAMPLE_GAP_S):
        raise UsageError(f"--timeout-scale must be > 0, --soak-seconds >= 0 and 0 < --soak-interval <= {SOAK_MAX_SAMPLE_GAP_S}")
    return a


_EARLY_FLAGS: tuple[str, ...] = ("--report-out", "--kubeconfig", "--context")


def early_args(argv: list[str]) -> argparse.Namespace:
    """`--report-out` / `--kubeconfig` / `--context` extraction BEFORE full
    validation, independent of every other (possibly malformed) argument, so
    any usage or tool error still replaces a stale report with a FAIL report
    and can never echo the kubeconfig path or context name.  The last
    well-formed occurrence wins (`--flag value` with a value not starting
    with '-', or `--flag=value`)."""
    found: dict[str, str | None] = {f: None for f in _EARLY_FLAGS}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            break
        for f in _EARLY_FLAGS:
            if a == f:
                if i + 1 < len(argv) and argv[i + 1] and not argv[i + 1].startswith("-"):
                    found[f] = argv[i + 1]
                    i += 1
                break
            if a.startswith(f + "="):
                if a[len(f) + 1:]:
                    found[f] = a[len(f) + 1:]
                break
        i += 1
    return argparse.Namespace(report_out=found["--report-out"], kubeconfig=found["--kubeconfig"], context=found["--context"])


def exit_code_for(final: dict[str, Any], signals: list[int], fatal: bool) -> int:
    """The exit status is derived from the PUBLISHED verdict: 0 iff ok."""
    if signals:
        return 128 + int(signals[0])
    if final.get("ok") is True:
        return 0
    return 2 if fatal else 1


def main(argv: list[str] | None = None, runner: Callable[..., CmdResult] = subprocess_runner,
         log: Callable[[str], None] | None = None, clock: Callable[[], float] = time.monotonic,
         sleep: Callable[[float], None] = time.sleep, which: Callable[[str], str | None] = shutil.which) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if any(a in ("-h", "--help") for a in argv):
        build_arg_parser().print_help()
        return 0
    emit = log or (lambda m: print(m, file=sys.stderr, flush=True))
    ledger = SecretLedger()
    early = early_args(argv)
    register_config_redactions(ledger, early.kubeconfig, early.context)
    report_out = early.report_out or None
    started = time.time()
    gate = SIGNAL_GATE
    gate.reset()
    old_handlers = {s: signal.signal(s, gate.handler) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        return _main_body(argv, runner, emit, ledger, report_out, started, gate, clock, sleep, which)
    finally:
        for s, h in old_handlers.items():
            signal.signal(s, h)
        gate.reset()


def _main_body(argv: list[str], runner: Callable[..., CmdResult], emit: Callable[[str], None], ledger: SecretLedger,
               report_out: str | None, started: float, gate: SignalGate, clock: Callable[[], float],
               sleep: Callable[[float], None], which: Callable[[str], str | None] = shutil.which) -> int:
    configured: list[str] = []
    selected: list[str] = []
    identity: dict[str, Any] = dict(check_identity({}, False), cluster_pinned=False)
    using_default_versions = True
    run: OperatorStackRun | None = None
    rundir: PrivateDir | None = None
    error, fatal = "", False
    soak: dict[str, Any] | None = None
    teardown: dict[str, Any] | None = None
    rc_meta: dict[str, Any] | None = None
    rc_manifest_arg: str | None = None
    try:
        try:
            try:
                args = parse_args(argv)
            except UsageError as e:
                raise HarnessError(f"usage error: {e}") from None
            report_out = args.report_out
            register_config_redactions(ledger, args.kubeconfig, args.context)
            identity = dict(check_identity({}, args.allow_control), cluster_pinned=False)
            using_default_versions = Path(args.versions).resolve() == DEFAULT_VERSIONS_PATH.resolve()
            versions = load_versions(Path(args.versions))
            configured = [o["name"] for o in versions["operators"]]
            selected = select_operators(configured, args.operators)
            run_id = validate_run_id(args.run_id) if args.run_id else make_run_id()

            if args.rc:
                try:
                    req_bins = ["rustkube-server-single"] if args.rc_bin_dir else None
                    rc_info = _load_rc_hook().verify_rc(args.rc, args.rc_bin_dir, req_bins)
                except Exception as e:
                    raise HarnessError(f"RC manifest verification failed: {e}") from None
                rc_meta = {
                    k: rc_info[k]
                    for k in ("rc_id", "commit", "branch", "profile", "manifest_sha256", "verified_binaries")
                }
                rc_manifest_arg = args.rc

            if args.plan_only:
                specs = {o["name"]: o for o in versions["operators"]}
                plan = {
                    "gate": GATE, "run_id": run_id, "operators_selected": selected,
                    "using_default_versions": using_default_versions,
                    "counts_for_gate_possible": (
                        using_default_versions
                        and all(op in selected for op in REQUIRED_GATE_OPERATORS)
                        and selected == configured
                        and not args.allow_control
                    ),
                    "namespaces": [workload_namespace(run_id)] + [operator_namespace(run_id, specs[o]) for o in selected],
                    "charts": {o: {"version": specs[o]["chart"]["version"], "sha256": specs[o]["chart"]["sha256"]} for o in selected},
                    "teardown_plan": [list(s) for s in teardown_plan(selected, selected)],
                }
                print(json.dumps(plan, indent=2, sort_keys=True))
                return 0

            # Tool presence is checked HERE (run.sh always execs Python) so a
            # missing binary still publishes a FAIL report.
            for flag, binary in (("--kubectl", args.kubectl), ("--helm", args.helm)):
                if not which(binary):
                    raise HarnessError(f"required binary not found for {flag}")
            try:
                rundir = PrivateDir()
            except OSError as e:
                raise HarnessError(f"cannot create private run directory ({type(e).__name__})") from None
            kube = Kube(runner, args.kubectl, args.helm, args.kubeconfig, args.context, rundir=rundir)
            pin_ok, pin_cat, pin_err = kube.pin_cluster(ledger)
            if not pin_ok:
                identity["error_category"] = pin_cat
                raise HarnessError(pin_err)
            identity["cluster_pinned"] = True

            doc, r = kube.raw("/version")
            identity = dict(check_identity(doc, args.allow_control), cluster_pinned=True)
            if doc is None:
                cat = classify_kube_error(r)
                identity["error_category"] = cat
                raise HarnessError(f"cannot read /version (category={cat})")
            if not identity["proceed"]:
                raise HarnessError(identity["error"])

            hv = kube.helm("version", "--short", timeout=30)
            m = re.match(r"v(\d+)\.", hv.stdout.strip())
            if hv.rc != 0 or not m or int(m.group(1)) < int(versions.get("helm", {}).get("min_major", 3)):
                cat = classify_helm_error(hv) if hv.rc != 0 else "unsupported-version"
                raise HarnessError(f"helm >= v3 is required (category={cat})")
        except HarnessError as e:
            error, fatal = str(e), True
            emit(scrub_text(f"[{GATE}] ERROR: {error}", ledger))

        if not error:
            run = OperatorStackRun(kube, versions, selected, run_id, ledger, Path(args.chart_cache), args.offline,
                                   args.timeout_scale, args.soak_seconds, args.soak_interval, emit, clock=clock, sleep=sleep,
                                   rundir=rundir)
            run.log(f"run {run_id}: target is_rustkube={identity['is_rustkube']} operators={','.join(selected)}")
            try:
                try:
                    run.run_operators()
                    if run.installed:
                        soak = run.soak()
                except HarnessError as e:
                    error = str(e)
                except GateSignal:
                    pass
                except Exception as e:  # never skip teardown / publication
                    error = f"internal error ({type(e).__name__})"
            finally:
                gate.final = True  # teardown + publication run to completion
                teardown = run.teardown()
    except GateSignal:
        pass  # pre-run phases mutate nothing; the signal is reported below
    except Exception as e:
        error, fatal = (error or f"internal error ({type(e).__name__})"), True
    finally:
        gate.final = True
    try:
        unconfirmed = reap_all_live_groups()
        if unconfirmed:
            error = (error + "; " if error else "") + f"process-group cleanup unconfirmed for {len(unconfirmed)} group(s)"
            fatal = True
        if rundir is not None:
            try:
                rundir.cleanup()
            except HarnessError as e:
                error, fatal = (error + "; " if error else "") + str(e), True

        def build(sigs: list[int]) -> dict[str, Any]:
            err = error or (f"interrupted by signal {sigs[0]}" if sigs else "")
            report = build_report(run, identity, configured, selected, teardown, soak, started, time.time(), err,
                                  using_default_versions=using_default_versions, signals=sigs)
            if rc_meta is not None:
                report["rc"] = dict(rc_meta)
            final = finalize_report(report, ledger)
            final["exit_code"] = exit_code_for(final, sigs, fatal)
            return final

        if report_out:
            try:
                final = publish_report(Path(report_out), build, gate)
            except (OSError, HarnessError) as e:
                detail = str(e) if isinstance(e, HarnessError) else type(e).__name__
                emit(scrub_text(f"[{GATE}] ERROR: cannot publish report ({detail})", ledger))
                return 2
        else:
            final = build(list(gate.received))
        rc = int(final["exit_code"])
        if rc_manifest_arg and rc_meta is not None:
            try:
                _load_rc_hook().record_rc(
                    rc_manifest_arg,
                    GATE,
                    "PASS" if final.get("ok") else "FAIL",
                    str(report_out or "stdout"),
                    counts_for_gate=bool(final.get("counts_for_gate")),
                    verified_binaries=rc_meta.get("verified_binaries"),
                )
            except Exception as e:
                emit(scrub_text(f"[{GATE}] ERROR: cannot record RC result ({type(e).__name__})", ledger))
                rc = 2
        emit(scrub_text(f"[{GATE}] ok={final.get('ok')} counts_for_gate={final.get('counts_for_gate')} "
                        f"exit={rc} reasons={final.get('counts_for_gate_reasons')}", ledger))
        return rc
    finally:
        reap_all_live_groups()


if __name__ == "__main__":
    sys.exit(main())
