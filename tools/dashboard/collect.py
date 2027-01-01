#!/usr/bin/env python3
"""Collect the latest GitHub Actions runs for the dashboard into data.json.

The dashboard is a static page: `.github/workflows/dashboard.yml` runs this
collector with an authenticated token (5000 requests/hour) right before
deploying to GitHub Pages, so browsers never call the GitHub API themselves.

    collect.py --repo OWNER/NAME --out dashboard/public/data.json [--token TOKEN]

Token: `--token`, or GITHUB_TOKEN / GH_TOKEN in the environment. Without one
the API calls are unauthenticated (60 requests/hour) and may be rate limited;
every failure is recorded per workflow instead of aborting the whole file.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request
from typing import Any, Callable

#: (workflow file, display name) shown on the dashboard, in order.
WORKFLOWS: list[tuple[str, str]] = [
    ("ci.yml", "CI (Tier-1 gate)"),
    ("conformance.yml", "Conformance (two-node)"),
    ("conformance-smoke.yml", "Conformance smoke"),
    ("conformance-proof.yml", "Conformance proof (serial)"),
    ("e2e-extended.yml", "Extended e2e"),
    ("e2e-node.yml", "Node e2e"),
    ("storage-e2e.yml", "Storage e2e"),
    ("kubectl-test-cmd.yml", "kubectl test-cmd"),
    ("clusterloader2.yml", "ClusterLoader2"),
    ("lb-proof.yml", "Load balancer proof"),
    ("ha-3node.yml", "HA (three voters)"),
    ("portability.yml", "Portability"),
    ("upgrade-migration.yml", "Upgrade + migration"),
    ("supply-chain.yml", "Supply chain"),
    ("fuzz.yml", "Fuzz"),
    ("load-test.yml", "Load test"),
    ("coverage.yml", "Coverage"),
    ("bench-cargo-vs-forge.yml", "Benchmark (Cargo vs Forge)"),
    ("bench-forge-vs-fork.yml", "Benchmark (Forge vs Fork)"),
    ("dashboard.yml", "Dashboard"),
]

REPO_DEFAULT = "VibeSWE/rustkube"
CONFORMANCE_STATUS_URL = "https://raw.githubusercontent.com/VibeSWE/rustkube/conformance-status/status.json"
RAFT_EVIDENCE_URL = "https://raw.githubusercontent.com/VibeSWE/rustkube/raft-evidence/evidence.json"
RUNS_PER_WORKFLOW = 12
API = "https://api.github.com"

#: Fields kept per run; the rest of a GitHub run object is noise here.
RUN_FIELDS = (
    "id", "name", "run_number", "event", "status", "conclusion",
    "head_branch", "head_sha", "created_at", "updated_at", "html_url",
)


def now_utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def fetch_json(url: str, token: str | None, timeout: float = 30.0) -> Any:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "rustkube-dashboard"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs
        return json.load(resp)


def summarise_run(run: dict[str, Any]) -> dict[str, Any]:
    return {k: run.get(k) for k in RUN_FIELDS}


def collect(
    repo: str,
    token: str | None,
    fetch: Callable[[str, str | None], Any] = fetch_json,
    conformance_url: str = CONFORMANCE_STATUS_URL,
    per_workflow: int = RUNS_PER_WORKFLOW,
) -> dict[str, Any]:
    """Build the dashboard payload; one workflow's failure never hides another."""
    data: dict[str, Any] = {"repo": repo, "generated_at": now_utc(), "workflows": [], "conformance": None, "raft_evidence": None}
    for file, name in WORKFLOWS:
        entry: dict[str, Any] = {"file": file, "name": name, "latest": None, "runs": [], "error": None}
        try:
            url = f"{API}/repos/{repo}/actions/workflows/{file}/runs?per_page={per_workflow}"
            payload = fetch(url, token)
            runs = [summarise_run(r) for r in payload.get("workflow_runs", [])]
            entry["runs"] = runs
            entry["latest"] = runs[0] if runs else None
        except Exception as exc:  # noqa: BLE001 - reported in the page, never fatal
            entry["error"] = str(exc)
        data["workflows"].append(entry)
    try:
        data["conformance"] = fetch(conformance_url, None)
    except Exception as exc:  # noqa: BLE001
        data["conformance_error"] = str(exc)
    try:
        data["raft_evidence"] = fetch(RAFT_EVIDENCE_URL, None)
    except Exception as exc:  # noqa: BLE001
        data["raft_evidence_error"] = str(exc)
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("dashboard/public/data.json"))
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    parser.add_argument("--per-workflow", type=int, default=RUNS_PER_WORKFLOW)
    args = parser.parse_args(argv)

    data = collect(args.repo, args.token, per_workflow=args.per_workflow)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.out.with_suffix(args.out.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.replace(args.out)

    ok = sum(1 for w in data["workflows"] if w["error"] is None)
    print(f"wrote {args.out}: {ok}/{len(data['workflows'])} workflows, conformance={'yes' if data['conformance'] else 'no'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
