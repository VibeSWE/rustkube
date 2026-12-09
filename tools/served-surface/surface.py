"""Shared model of the served-surface gate (`tools/served-surface/surface.json`).

The fixture has two hand-reviewed parts next to the recorded one:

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
    most specific rule wins. This is the ONLY place ownership is recorded; a
    node's status is read from ``docs/build-graph/graph.yaml`` at test time.

``addons``
    ``{"<group/version>": {"reason", "preferredVersion", "resources"}}``: the
    RustKube add-on group-versions that are NOT part of the upstream surface
    but are expected (today only the built-in ``metrics.k8s.io/v1beta1``,
    which upstream and K3s serve through an aggregated metrics-server). Each
    carries a non-empty ``reason``, never names an upstream group-version, and
    records the exact discovery shape (the normalized resources).

``missing``
    Sorted ``<group/version>/<name>`` keys, one per line: the upstream
    resources the shipped server does not serve yet. Everything else in
    ``upstream`` is the SERVED BASELINE.

``compare`` implements the gate:

* a resource of the served baseline must be served, with exactly the upstream
  scope, kind, singular name, verbs, short names, categories and response
  group / version, WHATEVER the status of its owner (reopening a node never
  licenses dropping a resource);
* a resource listed in ``missing`` passes only while it is not served AND its
  owner is not ``done`` in the build graph: a node can only be marked ``done``
  once all of its resources left the list;
* a resource that is served but still listed in ``missing`` fails, so the
  change that starts serving it deletes its line in the same commit;
* nothing outside the upstream surface may be served, except an ``addons``
  group-version: it may be absent (``--no-metrics-api``) or served, and then
  exactly with its recorded resources (none more, none less, same shape) and
  its group in ``/apis`` with the recorded preferred version.

There is no ledger of exceptions for upstream resources. A branch that newly serves a resource
deletes that resource's line(s) from ``missing`` and changes nothing else.
``missing`` is never merged by hand: ``cargo xtask regen-surface`` regenerates
it (prune-only: it drops served keys, never adds one), is the git merge driver
of this file (set-wise 3-way merge), and ``--check`` runs in ``xtask ci-fast``
(see ``crates/xtask/src/served_surface.rs``). ``run.sh --served-out <file>``
writes the served snapshot that ``regen-surface --served <file>`` consumes.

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


def missing_problems(fixture: dict) -> list[str]:
    """Shape errors of the `missing` list (sorted, unique, upstream keys)."""
    missing = fixture.get("missing", [])
    out = []
    if "reopen" in fixture:
        out.append("fixture: the `reopen` ledger is gone; list unserved resources in `missing`")
    if list(missing) != sorted(set(missing)):
        out.append("fixture: `missing` must be sorted and free of duplicates")
    known = set(resource_keys(fixture["upstream"]))
    for key in missing:
        if key not in known:
            out.append(f"{key}: listed in `missing` but not an upstream resource")
    return out


def addon_problems(fixture: dict) -> list[str]:
    """Shape errors of the `addons` allowlist (reason, no upstream overlap)."""
    out = []
    upstream_gvs = set(fixture["upstream"]["resources"])
    upstream_groups = {g["name"] for g in fixture["upstream"]["groups"]}
    for gv, addon in fixture.get("addons", {}).items():
        if "/" not in gv:
            out.append(f"addon {gv}: a core (legacy) group-version cannot be an add-on")
            continue
        group, version = gv.split("/", 1)
        if gv in upstream_gvs or group in upstream_groups:
            out.append(f"addon {gv}: overlaps the upstream surface")
        if not str(addon.get("reason", "")).strip():
            out.append(f"addon {gv}: needs a non-empty `reason`")
        if addon.get("preferredVersion") != version:
            out.append(f"addon {gv}: `preferredVersion` must be {version!r}")
        if not addon.get("resources"):
            out.append(f"addon {gv}: records no resources")
    return out


def expected_surface(fixture: dict) -> dict:
    """The served surface the fixture demands: the served baseline (every
    upstream resource not listed in `missing`), exactly as upstream serves it."""
    upstream = fixture["upstream"]
    missing = set(fixture.get("missing", []))
    resources: dict[str, dict] = {}
    for gv, rs in upstream["resources"].items():
        for name, want in rs.items():
            if f"{gv}/{name}" not in missing:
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
    missing = set(fixture.get("missing", []))
    addons = fixture.get("addons", {})
    failures: list[str] = missing_problems(fixture) + addon_problems(fixture)
    report = {"served": [], "missing": [], "missingByOwner": {}, "byGroupVersion": {}, "addons": {}}
    served_res = served["resources"]
    baseline_gvs = set()

    for gv, rs in upstream["resources"].items():
        tally = report["byGroupVersion"].setdefault(gv, {"upstream": 0, "served": 0, "missing": 0})
        for name, want in rs.items():
            key = f"{gv}/{name}"
            tally["upstream"] += 1
            node = owner_rule(fixture.get("owners", {}).get(gv, {}), name)
            got = served_res.get(gv, {}).get(name)
            if key not in missing:
                baseline_gvs.add(gv)
            if node is None:
                failures.append(f"{key}: no owner rule in the fixture")
                continue
            status = statuses.get(node)
            if status is None:
                failures.append(f"{key}: owner {node!r} is not a node of the build graph")
                continue
            if key in missing:
                if got is not None:
                    failures.append(
                        f"{key}: served but listed in `missing` (owner {node}): delete its line from `missing` in "
                        "tools/served-surface/surface.json in the same change"
                    )
                elif status == "done":
                    failures.append(f"{key}: owned by done node {node} but NOT served")
                else:
                    tally["missing"] += 1
                    report["missing"].append({"resource": key, "node": node, "status": status})
                    report["missingByOwner"][node] = report["missingByOwner"].get(node, 0) + 1
                continue
            if got is None:
                failures.append(f"{key}: in the served baseline (owner {node}, {status}) but NOT served")
                continue
            for f in COMPARED:
                if want.get(f) != got.get(f):
                    failures.append(
                        f"{key}: {f} differs from upstream (owner {node}): served {got.get(f)!r}, upstream {want.get(f)!r}"
                    )
            tally["served"] += 1
            report["served"].append(key)

    served_addons = []
    for gv, rs in served_res.items():
        addon = addons.get(gv)
        if addon is not None and gv not in upstream["resources"]:
            # An expected RustKube add-on: served exactly as recorded.
            want_rs = addon.get("resources", {})
            for name in sorted(set(rs) | set(want_rs)):
                if name not in want_rs:
                    failures.append(f"{gv}/{name}: served but not a resource of the {gv} add-on")
                elif name not in rs:
                    failures.append(f"{gv}/{name}: the {gv} add-on is served without it")
                else:
                    for f in COMPARED:
                        if want_rs[name].get(f) != rs[name].get(f):
                            failures.append(
                                f"{gv}/{name}: {f} differs from the {gv} add-on: served {rs[name].get(f)!r}, "
                                f"recorded {want_rs[name].get(f)!r}"
                            )
            served_addons.append(gv)
            report["addons"][gv] = "served"
            continue
        for name in rs:
            if name not in upstream["resources"].get(gv, {}):
                failures.append(f"{gv}/{name}: served but not part of the upstream {upstream['kubernetesVersion']} surface")
    for gv in addons:
        report["addons"].setdefault(gv, "absent")

    # Group / version lists follow from the resources: a group-version is
    # served exactly when one of its resources is in the served baseline.
    want_core = [v for v in upstream["coreVersions"] if v in baseline_gvs]
    if served.get("coreVersions") != want_core:
        failures.append(f"/api versions: served {served.get('coreVersions')!r}, expected {want_core!r}")
    want_groups = []
    for g in upstream["groups"]:
        versions = [v for v in g["versions"] if f"{g['name']}/{v}" in baseline_gvs]
        if versions:
            preferred = g["preferredVersion"] if g["preferredVersion"] in versions else versions[0]
            want_groups.append({"name": g["name"], "versions": versions, "preferredVersion": preferred})
    for gv in served_addons:
        group, version = gv.split("/", 1)
        entry = next((g for g in want_groups if g["name"] == group), None)
        if entry is None:
            entry = {"name": group, "versions": [], "preferredVersion": addons[gv]["preferredVersion"]}
            want_groups.append(entry)
        entry["versions"].append(version)
    got_groups = sorted(served.get("groups", []), key=lambda g: g["name"])
    if got_groups != sorted(want_groups, key=lambda g: g["name"]):
        failures.append(
            "/apis groups: served "
            + json.dumps(got_groups, sort_keys=True)
            + ", expected "
            + json.dumps(sorted(want_groups, key=lambda g: g["name"]), sort_keys=True)
        )
    return failures, report
