"""Shared model of the served-surface gate (`tools/served-surface/surface.json`).

The fixture has three hand-reviewed parts next to the recorded one:

``upstream``
    What a stock kube-apiserver of the pinned release serves by default
    (``record_upstream.py``; never edited by hand): for every group-version,
    each resource and subresource with scope, kind, singular name, verbs, short
    names, categories and (for subresources answering with another kind, such
    as ``scale``) the response group / version.

``owners``
    ``{"<group/version>": {"<rule>": "<build-graph node id>"}}``: the node that
    owns each resource. A rule is an exact discovery name (``pods/log``), a
    ``<resource>/*`` wildcard over that resource's subresources, or ``*``; the
    most specific rule wins.

``reopen``
    ``{"<group/version>/<name>": {"node": ..., "evidence": ...}}``: resources
    whose owner is marked ``done`` in ``docs/build-graph/graph.yaml`` although
    the shipped server does not serve them. It is the explicit ledger of nodes
    the coordinator has to reopen; an entry is only legal while its owner is
    still ``done`` and the resource is still unserved, so it can never hide a
    regression or outlive the reopening.

``compare`` implements the gate:

* a resource owned by a ``done`` node must be served, with exactly the
  upstream scope, kind, singular name, verbs, short names, categories and
  response group / version;
* a resource owned by a node that is not ``done`` (or listed in ``reopen``)
  is expected-missing and must NOT be served;
* nothing outside the upstream surface may be served;
* every ``reopen`` entry must still be justified.

`crates/rustkube-server-single/tests/suite/served_surface.rs` implements the
same rules in Rust for the tier-1 run.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]
GRAPH = REPO_ROOT / "docs" / "build-graph" / "graph.yaml"

# Fields compared between upstream and the served surface.
COMPARED = ("kind", "namespaced", "singularName", "verbs", "shortNames", "categories", "group", "version")


def dump(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def _resource(r: dict) -> dict:
    out = {
        "kind": r["kind"],
        "namespaced": bool(r["namespaced"]),
        "singularName": r.get("singularName", ""),
        "verbs": sorted(r.get("verbs") or []),
    }
    if r.get("shortNames"):
        out["shortNames"] = sorted(r["shortNames"])
    if r.get("categories"):
        out["categories"] = sorted(r["categories"])
    # Subresources answering with a kind of another group-version (`scale`,
    # `eviction`, `token`) carry it explicitly.
    if r.get("group") or r.get("version"):
        out["group"] = r.get("group", "")
        out["version"] = r.get("version", "")
    return out


def normalize_discovery(version: str, core: list[str], groups: list[dict], docs: dict[str, dict]) -> dict:
    """Normalizes legacy discovery documents (`APIResourceList` per group-version)."""
    resources = {}
    for gv in sorted(docs):
        doc = docs[gv]
        if doc.get("groupVersion") != gv:
            raise ValueError(f"discovery document of {gv} names {doc.get('groupVersion')!r}")
        resources[gv] = {r["name"]: _resource(r) for r in sorted(doc.get("resources") or [], key=lambda r: r["name"])}
    return {
        "kubernetesVersion": version,
        "coreVersions": list(core),
        "groups": [
            {"name": g["name"], "versions": list(g["versions"]), "preferredVersion": g["preferredVersion"]} for g in groups
        ],
        "resources": resources,
    }


def resource_keys(surface: dict) -> Iterator[str]:
    """`<group/version>/<name>` of every resource and subresource."""
    for gv, rs in surface["resources"].items():
        for name in rs:
            yield f"{gv}/{name}"


def split_key(key: str, surface_gvs) -> tuple[str, str]:
    """Splits `<group/version>/<name>` (the name may itself contain `/`)."""
    for gv in sorted(surface_gvs, key=len, reverse=True):
        if key.startswith(gv + "/"):
            return gv, key[len(gv) + 1 :]
    raise KeyError(key)


def owner_rule(rules: dict[str, str], name: str) -> str | None:
    if name in rules:
        return rules[name]
    if "/" in name:
        wild = name.split("/", 1)[0] + "/*"
        if wild in rules:
            return rules[wild]
        # A subresource without its own rule belongs to its resource's owner.
        parent = name.split("/", 1)[0]
        if parent in rules:
            return rules[parent]
    return rules.get("*")


def owner_of(fixture: dict, key: str) -> str | None:
    gv, name = split_key(key, fixture["upstream"]["resources"])
    return owner_rule(fixture.get("owners", {}).get(gv, {}), name)


_ID = re.compile(r"^- id: (\S+)\s*$")
_STATUS = re.compile(r"^  status: (\S+)\s*$")


def graph_statuses(path: Path = GRAPH) -> dict[str, str]:
    """`{node id: status}` of the build graph (top-level `- id:` / `  status:` lines)."""
    out: dict[str, str] = {}
    current = None
    for line in path.read_text().splitlines():
        m = _ID.match(line)
        if m:
            current = m.group(1)
            continue
        m = _STATUS.match(line)
        if m and current is not None:
            if current in out:
                raise ValueError(f"node {current} has two status lines")
            out[current] = m.group(1)
    return out


def expected_surface(fixture: dict, statuses: dict[str, str]) -> dict:
    """The served surface the fixture demands: every resource owned by a `done`
    node that is not in the `reopen` ledger, exactly as upstream serves it."""
    upstream = fixture["upstream"]
    reopen = fixture.get("reopen", {})
    resources: dict[str, dict] = {}
    for gv, rs in upstream["resources"].items():
        for name, want in rs.items():
            node = owner_rule(fixture.get("owners", {}).get(gv, {}), name)
            if f"{gv}/{name}" not in reopen and statuses.get(node) == "done":
                resources.setdefault(gv, {})[name] = dict(want)
    groups = []
    for g in upstream["groups"]:
        versions = [v for v in g["versions"] if f"{g['name']}/{v}" in resources]
        if versions:
            preferred = g["preferredVersion"] if g["preferredVersion"] in versions else versions[0]
            groups.append({"name": g["name"], "versions": versions, "preferredVersion": preferred})
    return {
        "kubernetesVersion": upstream["kubernetesVersion"],
        "coreVersions": [v for v in upstream["coreVersions"] if v in resources],
        "groups": groups,
        "resources": resources,
    }


def compare(fixture: dict, served: dict, statuses: dict[str, str]) -> tuple[list[str], dict]:
    """Returns `(failures, report)` of the served surface against the fixture."""
    upstream = fixture["upstream"]
    reopen = fixture.get("reopen", {})
    failures: list[str] = []
    report = {"served": [], "expectedMissing": [], "reopen": [], "byGroupVersion": {}}
    seen_reopen = set()
    served_res = served["resources"]

    for gv, rs in upstream["resources"].items():
        tally = report["byGroupVersion"].setdefault(gv, {"upstream": 0, "served": 0, "expectedMissing": 0, "reopen": 0})
        for name, want in rs.items():
            key = f"{gv}/{name}"
            tally["upstream"] += 1
            node = owner_rule(fixture.get("owners", {}).get(gv, {}), name)
            got = served_res.get(gv, {}).get(name)
            if node is None:
                failures.append(f"{key}: no owner rule in the fixture")
                continue
            status = statuses.get(node)
            if status is None:
                failures.append(f"{key}: owner {node!r} is not a node of the build graph")
                continue
            gap = reopen.get(key)
            if gap is not None:
                seen_reopen.add(key)
                if gap.get("node") != node:
                    failures.append(f"{key}: reopen entry names {gap.get('node')!r} but the owner is {node!r}")
                if not str(gap.get("evidence", "")).strip():
                    failures.append(f"{key}: reopen entry without evidence")
                if status != "done":
                    failures.append(f"{key}: reopen entry is stale, owner {node} is {status}: delete the entry")
                elif got is not None:
                    failures.append(f"{key}: listed in reopen but served: delete the entry (owner {node})")
                else:
                    tally["reopen"] += 1
                    report["reopen"].append({"resource": key, "node": node})
                continue
            if status == "done":
                if got is None:
                    failures.append(f"{key}: owned by done node {node} but NOT served")
                    continue
                for f in COMPARED:
                    if want.get(f) != got.get(f):
                        failures.append(
                            f"{key}: {f} differs from upstream (owner {node}): served {got.get(f)!r}, upstream {want.get(f)!r}"
                        )
                tally["served"] += 1
                report["served"].append(key)
            else:
                if got is not None:
                    failures.append(
                        f"{key}: expected-missing (owner {node} is {status}) but served: mark the owner done or fix the owner rule"
                    )
                    continue
                tally["expectedMissing"] += 1
                report["expectedMissing"].append({"resource": key, "node": node, "status": status})

    for key in reopen:
        if key not in seen_reopen:
            failures.append(f"{key}: reopen entry does not name an upstream resource")
    for gv, rs in served_res.items():
        for name in rs:
            if name not in upstream["resources"].get(gv, {}):
                failures.append(f"{gv}/{name}: served but not part of the upstream {upstream['kubernetesVersion']} surface")

    # Group / version lists follow from the resources: a group-version is
    # served exactly when one of its resources is expected to be.
    expect_gvs = {split_key(k, upstream["resources"])[0] for k in report["served"]}
    want_core = [v for v in upstream["coreVersions"] if v in expect_gvs]
    if served.get("coreVersions") != want_core:
        failures.append(f"/api versions: served {served.get('coreVersions')!r}, expected {want_core!r}")
    want_groups = []
    for g in upstream["groups"]:
        versions = [v for v in g["versions"] if f"{g['name']}/{v}" in expect_gvs]
        if versions:
            preferred = g["preferredVersion"] if g["preferredVersion"] in versions else versions[0]
            want_groups.append({"name": g["name"], "versions": versions, "preferredVersion": preferred})
    got_groups = sorted(served.get("groups", []), key=lambda g: g["name"])
    if got_groups != sorted(want_groups, key=lambda g: g["name"]):
        failures.append(
            "/apis groups: served "
            + json.dumps(got_groups, sort_keys=True)
            + ", expected "
            + json.dumps(sorted(want_groups, key=lambda g: g["name"]), sort_keys=True)
        )
    return failures, report
