#!/usr/bin/env python3
"""Unit tests for the Forge vs Fork benchmark report generator (no network/builds)."""
from __future__ import annotations

import copy
import importlib.util
import os
import pathlib
import tempfile
import threading
import unittest

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("bench_fvf_report", HERE / "report.py")
assert _spec is not None and _spec.loader is not None
report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(report)

_bspec = importlib.util.spec_from_file_location("bench_fvf_bench", HERE / "bench.py")
assert _bspec is not None and _bspec.loader is not None
bench = importlib.util.module_from_spec(_bspec)
_bspec.loader.exec_module(bench)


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
        "fork": {"source": "fork", "version": "v0.2.3-rk3", "unwind_tables": "0", "wall_s": 139.2, "peak_rss_mib": 3883.0},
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
            self.assertIn("Forge Upstream (v0.2.3) vs Fork (v0.2.3-rk3)", h)
            self.assertIn("35.63 MiB", h)
            self.assertIn("data-theme=\"dark\"", h)
            self.assertIn("Per-Round API Results", h)
            self.assertIn("tmpfs (/dev/shm)", h)
            self.assertIn("| Raw binary (MiB) | 40.47 | 35.63 |", m)
            self.assertNotIn("Peak Build RSS Attribution", h)
            self.assertNotIn("Peak Build RSS Attribution", m)

    def test_renders_peak_rss_attribution_and_single_proc_hwm(self) -> None:
        data = copy.deepcopy(SAMPLE)
        data["builds"]["upstream"].update({
            "peak_rss_anon_mib": 3200.0,
            "peak_swap_mib": 128.0,
            "peak_t_s": 84.3,
            "max_single_proc_hwm_mib": 2950.0,
            "peak_procs": [
                {"pid": 101, "label": "rustc:rustkube_server_single(lib)", "rss_mib": 2800.5, "anon_mib": 2500.0},
                {"pid": 102, "label": "ld.lld", "rss_mib": 410.0, "anon_mib": 300.0},
            ],
        })
        data["builds"]["fork"].update({
            "peak_rss_anon_mib": 3100.0,
            "peak_swap_mib": 0.0,
            "peak_t_s": 79.1,
            "max_single_proc_hwm_mib": 2700.0,
            "peak_procs": [
                {"pid": 201, "label": "rustc:rustkube(bin)", "rss_mib": 2650.0, "anon_mib": 2400.0},
            ],
        })
        h = report.render_html(data)
        m = report.render_markdown(data)
        self.assertIn("Build max single-proc HWM (MiB)", m)
        self.assertIn("| 2950 | 2700 |", m)
        self.assertIn("### Peak Build RSS Attribution", m)
        self.assertIn("t=84.3s", m)
        self.assertIn("rustc:rustkube_server_single(lib)", m)
        self.assertIn("rustc:rustkube(bin)", m)
        self.assertIn("Build max single-proc HWM", h)
        self.assertIn("2,950 MiB", h)
        self.assertIn("Peak Build RSS Attribution", h)
        self.assertIn("at t=79.1s", h)


class BenchHelpersTests(unittest.TestCase):
    def test_proc_label_and_status_parsing(self) -> None:
        self.assertEqual(
            bench._proc_label(b"/usr/bin/rustc\x00--crate-name\x00rk_apiserver\x00--crate-type\x00lib\x00"),
            "rustc:rk_apiserver(lib)",
        )
        self.assertEqual(
            bench._proc_label(b"/tmp/out/rustc\x00--crate-name=rustkube\x00--crate-type=bin\x00"),
            "rustc:rustkube(bin)",
        )
        self.assertEqual(bench._proc_label(b"/usr/bin/rustc\x00-vV\x00"), "rustc")
        self.assertEqual(bench._proc_label(b"/usr/bin/ld.lld\x00-o\x00out\x00"), "ld.lld")
        self.assertEqual(bench._proc_label(b""), "unknown")
        status = "Name:\trustc\nVmHWM:\t  4096 kB\nVmRSS:\t  2048 kB\nRssAnon:\t  1024 kB\nVmSwap:\t   512 kB\n"
        self.assertEqual(bench._parse_proc_status(status), (2048, 1024, 512, 4096))

    def test_sample_tree_rss_self(self) -> None:
        out: dict[str, object] = {}
        ev = threading.Event()
        t = threading.Thread(target=bench._sample_tree_rss, args=(os.getpid(), ev, out, 0.02), daemon=True)
        t.start()
        ev.wait(0.06)
        ev.set()
        t.join(timeout=2)
        if os.path.isdir("/proc"):
            self.assertGreater(out["peak_rss_mib"], 0.0)
            self.assertGreaterEqual(out["max_single_proc_hwm_mib"], out["peak_rss_mib"])
            self.assertIn("peak_rss_anon_mib", out)
            self.assertIn("peak_swap_mib", out)
            self.assertIn("peak_t_s", out)
            self.assertTrue(out["peak_procs"])
            self.assertEqual(out["peak_procs"][0]["pid"], os.getpid())


if __name__ == "__main__":
    unittest.main()
