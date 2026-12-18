#!/usr/bin/env python3
"""Unit tests for the Cargo vs Forge GitHub Pages artifact publisher (stdlib unittest, no network)."""
from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
import urllib.request
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("dashboard_fetch_bench", HERE / "fetch_bench_report.py")
assert _spec is not None and _spec.loader is not None
fetch_bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fetch_bench)


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


class FetchBenchReportTests(unittest.TestCase):
    def test_publishes_latest_successful_artifact_and_skips_unsafe_entries(self) -> None:
        runs = {
            "workflow_runs": [
                {"id": 103, "run_number": 5, "conclusion": "failure", "head_branch": "main", "head_sha": "c" * 40, "html_url": "https://example.invalid/103"},
                {"id": 102, "run_number": 4, "conclusion": "success", "head_branch": "feature", "head_sha": "b" * 40, "html_url": "https://example.invalid/102"},
                {"id": 101, "run_number": 3, "conclusion": "success", "head_branch": "main", "head_sha": "a" * 40, "html_url": "https://example.invalid/101", "created_at": "2026-12-16T21:00:00Z"},
            ]
        }
        artifacts = {
            101: {
                "artifacts": [
                    {"id": 1, "name": "cargo-vs-forge-report", "expired": True, "archive_download_url": "https://api.github.com/expired"},
                    {"id": 2, "name": "cargo-vs-forge-report", "expired": False, "archive_download_url": "https://api.github.com/good"},
                ]
            },
            102: {
                "artifacts": [
                    {"id": 3, "name": "cargo-vs-forge-report", "expired": False, "archive_download_url": "https://api.github.com/feature"},
                ]
            },
        }
        archive = make_zip({
            "cargo-vs-forge-report.html": b"<!doctype html><html><body>bench ok</body></html>",
            "benchmark-results.json": b'{"ok":true}\n',
            "step-summary.md": b"## Summary\n",
            "../escape.html": b"evil",
            "nested/ignored.txt": b"nope",
            "unexpected.txt": b"nope",
        })

        def fake_fetch(url: str, token: str | None) -> dict:
            if "/runs?" in url:
                return runs
            for rid, payload in artifacts.items():
                if f"/runs/{rid}/artifacts" in url:
                    return payload
            raise AssertionError(f"unexpected url: {url}")

        downloaded_urls: list[str] = []

        def fake_download(url: str, token: str | None) -> bytes:
            downloaded_urls.append(url)
            return archive

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "bench"
            meta = fetch_bench.publish_latest_bench_report(
                "o/r", out_dir, "tok", fetch=fake_fetch, download=fake_download
            )
            self.assertTrue(meta["published"])
            self.assertEqual(meta["run_id"], 102)
            self.assertEqual(meta["run_number"], 4)
            self.assertEqual(meta["head_branch"], "feature")
            self.assertEqual(downloaded_urls, ["https://api.github.com/feature"])
            self.assertFalse((out_dir / "index.html").exists(), "Astro owns the benchmark page")
            self.assertEqual((out_dir / "cargo-vs-forge-report.html").read_bytes(), b"<!doctype html><html><body>bench ok</body></html>")
            self.assertTrue((out_dir / "benchmark-results.json").is_file())
            self.assertTrue((out_dir / "step-summary.md").is_file())
            self.assertFalse((out_dir.parent / "escape.html").exists())
            self.assertFalse((out_dir / "unexpected.txt").exists())
            saved_meta = json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))
            self.assertTrue(saved_meta["published"])

    def test_optional_preferred_branch_selects_older_main_run(self) -> None:
        runs = {
            "workflow_runs": [
                {"id": 202, "run_number": 6, "conclusion": "success", "head_branch": "feature", "html_url": "https://example.invalid/202"},
                {"id": 201, "run_number": 5, "conclusion": "success", "head_branch": "main", "html_url": "https://example.invalid/201"},
            ]
        }
        artifacts = {
            201: {"artifacts": [{"id": 1, "name": "cargo-vs-forge-report", "expired": False, "archive_download_url": "https://api.github.com/main"}]},
            202: {"artifacts": [{"id": 2, "name": "cargo-vs-forge-report", "expired": False, "archive_download_url": "https://api.github.com/feature"}]},
        }

        def fake_fetch(url: str, token: str | None) -> dict:
            if "/runs?" in url:
                return runs
            for rid, payload in artifacts.items():
                if f"/runs/{rid}/artifacts" in url:
                    return payload
            raise AssertionError(f"unexpected url: {url}")

        downloaded_urls: list[str] = []

        def fake_download(url: str, token: str | None) -> bytes:
            downloaded_urls.append(url)
            return make_zip({
                "cargo-vs-forge-report.html": b"<!doctype html><html><body>main ok</body></html>",
            })

        with tempfile.TemporaryDirectory() as tmp:
            meta = fetch_bench.publish_latest_bench_report(
                "o/r", pathlib.Path(tmp) / "bench", "tok", preferred_branch="main",
                fetch=fake_fetch, download=fake_download,
            )
            self.assertTrue(meta["published"])
            self.assertEqual(meta["run_id"], 201)
            self.assertEqual(downloaded_urls, ["https://api.github.com/main"])

    def test_fallback_metadata_on_no_artifacts_or_api_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "bench"
            meta = fetch_bench.publish_latest_bench_report(
                "o/r", out_dir, None, fetch=lambda url, token: {"workflow_runs": []}
            )
            self.assertFalse(meta["published"])
            self.assertIn("No non-expired", meta["reason"])
            self.assertEqual(json.loads((out_dir / "meta.json").read_text()), meta)
            self.assertFalse((out_dir / "index.html").exists())

            def boom(url: str, token: str | None) -> dict:
                raise OSError("network <boom>")

            meta2 = fetch_bench.publish_latest_bench_report("o/r", out_dir, None, fetch=boom)
            self.assertFalse(meta2["published"])
            self.assertIn("network <boom>", meta2["reason"])
            self.assertEqual(json.loads((out_dir / "meta.json").read_text()), meta2)
            self.assertFalse((out_dir / "index.html").exists())

    def test_cross_host_redirect_strips_authorization_header(self) -> None:
        handler = fetch_bench._StripAuthOnCrossHostRedirect()
        req = urllib.request.Request(
            "https://api.github.com/repos/o/r/actions/artifacts/1/zip",
            headers={"Authorization": "Bearer secret", "Accept": "application/vnd.github+json"},
        )
        redirected = handler.redirect_request(
            req, None, 302, "Found", {}, "https://pipelines.actions.githubusercontent.com/blob?sig=abc"
        )
        assert redirected is not None
        self.assertIsNone(redirected.get_header("Authorization"))
        self.assertIsNone(redirected.get_header("Accept"))

        same_host = handler.redirect_request(
            req, None, 302, "Found", {}, "https://api.github.com/other"
        )
        assert same_host is not None
        self.assertEqual(same_host.get_header("Authorization"), "Bearer secret")

    def test_custom_workflow_and_artifact_for_forge_vs_fork(self) -> None:
        runs = {"workflow_runs": [{"id": 301, "run_number": 1, "conclusion": "success", "head_branch": "main", "html_url": "https://example.invalid/301"}]}
        arts = {"artifacts": [{"id": 9, "name": "forge-vs-fork-report", "expired": False, "archive_download_url": "https://api.github.com/fvf"}]}
        seen_urls: list[str] = []

        def fake_fetch(url: str, token: str | None) -> dict:
            seen_urls.append(url)
            return runs if "/runs?" in url else arts

        archive = make_zip({
            "forge-vs-fork-report.html": b"<!doctype html><html><body>fvf</body></html>",
            "cargo-vs-forge-report.html": b"should be skipped",
            "benchmark-results.json": b'{"ok":true}\n',
        })
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = pathlib.Path(tmp) / "bench-fork"
            meta = fetch_bench.publish_latest_bench_report(
                "o/r", out_dir, "tok",
                workflow_file="bench-forge-vs-fork.yml",
                artifact_name="forge-vs-fork-report",
                html_file="forge-vs-fork-report.html",
                fetch=fake_fetch,
                download=lambda u, t: archive,
            )
            self.assertTrue(meta["published"])
            self.assertEqual(meta["workflow"], "bench-forge-vs-fork.yml")
            self.assertIn("bench-forge-vs-fork.yml", seen_urls[0])
            self.assertTrue((out_dir / "forge-vs-fork-report.html").is_file())
            self.assertFalse((out_dir / "cargo-vs-forge-report.html").exists())


if __name__ == "__main__":
    unittest.main()
