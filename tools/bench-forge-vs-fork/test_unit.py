#!/usr/bin/env python3
"""Unit tests for the Forge vs Fork benchmark report generator (no network/builds)."""
from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("bench_fvf_report", HERE / "report.py")
assert _spec is not None and _spec.loader is not None
report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report)


SAMPLE = {
    "schema": 1,
    "generated_at": "2026-12-18T14:00:00Z",
    "commit": "abcdef1234567890",
    "rustc": "rustc 1.100.1",
    "platform": "Linux x86_64",
    "policy": "z",
    "build_jobs": 4,
    "builds": {
        "upstream": {"source": "upstream", "version": "v0.2.3", "unwind_tables": "1", "wall_s": 148.8, "peak_rss_mib": 3711.0},
        "fork": {"source": "fork", "version": "v0.2.3-rk1", "unwind_tables": "0", "wall_s": 139.2, "peak_rss_mib": 3883.0},
    },
    "size": {
        "upstream": {"raw_mib": 40.47, "xz_mib": 12.35, "sections_bytes": {".text": 33637 * 1024, ".eh_frame": 5004 * 1024}},
        "fork": {"raw_mib": 35.63, "xz_mib": 11.69, "sections_bytes": {".text": 33601 * 1024, ".eh_frame": 86 * 1024}},
    },
    "cold_start": {"upstream": {"median_ms": 1.80}, "fork": {"median_ms": 1.90}},
    "import": {"objects": 8192, "upstream": {"obj_s": 115244.0}, "fork": {"obj_s": 116264.0}},
    "api": {
        "rounds": 2,
        "storage": "tmpfs (/dev/shm)",
        "aggregation": "median",
        "upstream": {
            "ops_s": 6515.0, "p99_get_ms": 2.404, "p99_create_ms": 3.286, "p99_list_ms": 2.489, "p99_update_ms": 3.29, "p99_delete_ms": 2.51, "hwm_mib": 105.9,
            "runs": [{"order": 1, "round": 1, "ops_s": 6515.0, "p99_get_ms": 2.404, "p99_list_ms": 2.489, "p99_create_ms": 3.286, "p99_update_ms": 3.29, "p99_delete_ms": 2.51, "hwm_mib": 105.9}],
        },
        "fork": {
            "ops_s": 6660.0, "p99_get_ms": 2.410, "p99_create_ms": 3.373, "p99_list_ms": 2.428, "p99_update_ms": 3.28, "p99_delete_ms": 2.49, "hwm_mib": 98.9,
            "runs": [{"order": 2, "round": 1, "ops_s": 6660.0, "p99_get_ms": 2.410, "p99_list_ms": 2.428, "p99_create_ms": 3.373, "p99_update_ms": 3.28, "p99_delete_ms": 2.49, "hwm_mib": 98.9}],
        },
    },
}


class ReportTests(unittest.TestCase):
    def test_delta_polarity(self) -> None:
        self.assertEqual(report.delta(100.0, 90.0, higher_is_better=False), ("-10.0%", "good"))
        self.assertEqual(report.delta(100.0, 110.0, higher_is_better=False), ("+10.0%", "bad"))
        self.assertEqual(report.delta(100.0, 110.0, higher_is_better=True), ("+10.0%", "good"))
        self.assertEqual(report.delta(100.0, 100.4, higher_is_better=True)[1], "neutral")

    def test_writes_html_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            html_out = pathlib.Path(td) / "report.html"
            md_out = pathlib.Path(td) / "summary.md"
            report.write_report(SAMPLE, html_out, md_out)
            h = html_out.read_text(encoding="utf-8")
            m = md_out.read_text(encoding="utf-8")
            self.assertIn("Forge Upstream (v0.2.3) vs Fork (v0.2.3-rk1)", h)
            self.assertIn("35.63 MiB", h)
            self.assertIn("data-theme=\"dark\"", h)
            self.assertIn("Per-Round API Results", h)
            self.assertIn("tmpfs (/dev/shm)", h)
            self.assertIn("| Raw binary (MiB) | 40.47 | 35.63 |", m)


if __name__ == "__main__":
    unittest.main()
