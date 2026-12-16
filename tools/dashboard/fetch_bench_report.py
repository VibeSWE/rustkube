#!/usr/bin/env python3
"""Fetch the latest Cargo vs Forge HTML benchmark artifact for GitHub Pages.

Invoked by `.github/workflows/dashboard.yml` right before `upload-pages-artifact`
so the latest `cargo-vs-forge-report` HTML report is served directly at
`/bench/` without needing to download and unzip an Actions artifact.

    fetch_bench_report.py --repo OWNER/NAME --out-dir dashboard/bench [--token TOKEN]

Failures (missing token, no successful run yet, expired artifacts, or transient
API errors) write a clean placeholder `index.html` and exit 0 so the rest of
the GitHub Pages dashboard deploy is never blocked.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import html as _html
import io
import json
import os
import pathlib
import sys
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Callable

REPO_DEFAULT = "VibeSWE/rustkube"
WORKFLOW_FILE = "bench-cargo-vs-forge.yml"
ARTIFACT_NAME = "cargo-vs-forge-report"
ALLOWED_FILES = frozenset({
    "cargo-vs-forge-report.html",
    "benchmark-results.json",
    "step-summary.md",
})
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_MEMBER_BYTES = 50 * 1024 * 1024
API = "https://api.github.com"


class _StripAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """Drop Authorization header when GitHub redirects artifact downloads to blob storage."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_host = urllib.parse.urlsplit(req.full_url).hostname
        new_host = urllib.parse.urlsplit(new_req.full_url).hostname
        if old_host != new_host:
            new_req.remove_header("Authorization")
            new_req.remove_header("Accept")
        return new_req


def now_utc() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def fetch_json(url: str, token: str | None, timeout: float = 30.0) -> Any:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "rustkube-dashboard"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https API URL
        return json.load(resp)


def download_bytes(url: str, token: str | None, timeout: float = 60.0) -> bytes:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "rustkube-dashboard"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    opener = urllib.request.build_opener(_StripAuthOnCrossHostRedirect())
    req = urllib.request.Request(url, headers=headers)
    with opener.open(req, timeout=timeout) as resp:  # noqa: S310 - fixed https API URL
        data = resp.read(MAX_ARCHIVE_BYTES + 1)
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError(f"artifact archive exceeds {MAX_ARCHIVE_BYTES} bytes")
    return data


def _extract_allowlisted(archive_bytes: bytes) -> dict[str, bytes]:
    extracted: dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            pure = pathlib.PurePosixPath(info.filename)
            if pure.is_absolute() or ".." in pure.parts or len(pure.parts) != 1:
                continue
            name = pure.name
            if name not in ALLOWED_FILES:
                continue
            if info.file_size > MAX_MEMBER_BYTES:
                raise ValueError(f"artifact member {name} exceeds {MAX_MEMBER_BYTES} bytes")
            raw = zf.read(info)
            if len(raw) > MAX_MEMBER_BYTES:
                raise ValueError(f"artifact member {name} uncompressed size exceeds limit")
            extracted[name] = raw
    return extracted


def _render_placeholder(repo: str, reason: str) -> str:
    actions_url = f"https://github.com/{repo}/actions/workflows/{WORKFLOW_FILE}"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>RustKube — Cargo vs Forge Benchmark</title>
  <link rel="stylesheet" href="../style.css">
</head>
<body>
  <header class="top">
    <div>
      <h1>Cargo vs Forge Benchmark</h1>
      <p class="sub">No published benchmark report available yet.</p>
    </div>
    <div class="actions">
      <a class="button" href="../">Dashboard</a>
      <a class="button" href="{_html.escape(actions_url, quote=True)}" rel="noreferrer">Actions Workflow</a>
    </div>
  </header>
  <main>
    <section class="panel">
      <h2>Report not yet published</h2>
      <p class="empty">{_html.escape(reason)}</p>
      <p class="meta">Trigger <strong>Benchmark (Cargo vs Forge)</strong> from GitHub Actions; once it completes, this page updates automatically.</p>
    </section>
  </main>
</body>
</html>
"""


def _write_atomic(path: pathlib.Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(content)
    tmp.replace(path)


def publish_latest_bench_report(
    repo: str,
    out_dir: pathlib.Path,
    token: str | None,
    *,
    preferred_branch: str = "main",
    fetch: Callable[[str, str | None], Any] = fetch_json,
    download: Callable[[str, str | None], bytes] = download_bytes,
) -> dict[str, Any]:
    """Download the newest non-expired Cargo vs Forge report artifact into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    meta: dict[str, Any] = {
        "published": False,
        "repo": repo,
        "workflow": WORKFLOW_FILE,
        "artifact_name": ARTIFACT_NAME,
        "checked_at": now_utc(),
        "reason": "",
    }
    try:
        runs_url = f"{API}/repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs?status=completed&per_page=15"
        runs_payload = fetch(runs_url, token)
        runs = [r for r in runs_payload.get("workflow_runs", []) if r.get("conclusion") == "success"]
        # Prefer successful runs on `preferred_branch`, falling back to any other branch.
        ordered = [r for r in runs if r.get("head_branch") == preferred_branch] + [
            r for r in runs if r.get("head_branch") != preferred_branch
        ]
        chosen_run: dict[str, Any] | None = None
        chosen_artifact: dict[str, Any] | None = None
        for run in ordered:
            run_id = run.get("id")
            if not run_id:
                continue
            art_payload = fetch(f"{API}/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=30", token)
            for art in art_payload.get("artifacts", []):
                if art.get("name") == ARTIFACT_NAME and not art.get("expired") and art.get("archive_download_url"):
                    chosen_run = run
                    chosen_artifact = art
                    break
            if chosen_artifact is not None:
                break

        if chosen_run is None or chosen_artifact is None:
            meta["reason"] = f"No non-expired '{ARTIFACT_NAME}' artifact found in recent successful runs."
            _write_atomic(out_dir / "index.html", _render_placeholder(repo, meta["reason"]).encode("utf-8"))
            _write_atomic(out_dir / "meta.json", (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            return meta

        blob = download(str(chosen_artifact["archive_download_url"]), token)
        extracted = _extract_allowlisted(blob)
        html_bytes = extracted.get("cargo-vs-forge-report.html")
        if not html_bytes:
            meta["reason"] = f"Artifact '{ARTIFACT_NAME}' on run #{chosen_run.get('run_number')} did not contain cargo-vs-forge-report.html."
            _write_atomic(out_dir / "index.html", _render_placeholder(repo, meta["reason"]).encode("utf-8"))
            _write_atomic(out_dir / "meta.json", (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"))
            return meta

        for name, data in extracted.items():
            _write_atomic(out_dir / name, data)
        _write_atomic(out_dir / "index.html", html_bytes)

        meta.update({
            "published": True,
            "run_id": chosen_run.get("id"),
            "run_number": chosen_run.get("run_number"),
            "html_url": chosen_run.get("html_url"),
            "head_branch": chosen_run.get("head_branch"),
            "head_sha": chosen_run.get("head_sha"),
            "created_at": chosen_run.get("created_at"),
            "artifact_id": chosen_artifact.get("id"),
            "files": sorted(extracted.keys()),
        })
        _write_atomic(out_dir / "meta.json", (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        return meta
    except Exception as exc:  # noqa: BLE001 - never block dashboard Pages deploy
        meta["reason"] = f"Failed to fetch latest benchmark artifact: {exc}"
        _write_atomic(out_dir / "index.html", _render_placeholder(repo, meta["reason"]).encode("utf-8"))
        _write_atomic(out_dir / "meta.json", (json.dumps(meta, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        return meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=REPO_DEFAULT)
    parser.add_argument("--out-dir", type=pathlib.Path, default=pathlib.Path("dashboard/bench"))
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    parser.add_argument("--branch", default="main")
    args = parser.parse_args(argv)

    meta = publish_latest_bench_report(args.repo, args.out_dir, args.token, preferred_branch=args.branch)
    if meta["published"]:
        print(
            f"published {args.out_dir / 'index.html'} from run #{meta['run_number']} "
            f"({meta['head_branch']}@{str(meta.get('head_sha') or '')[:7]})"
        )
    else:
        print(f"wrote placeholder {args.out_dir / 'index.html'}: {meta['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
