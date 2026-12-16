"""Offline unit tests for Cargo vs Forge benchmark runner and HTML report generator."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import bench  # noqa: E402
import report  # noqa: E402


def sample_results(*, cpu_model: str = "AMD EPYC 7763 64-Core Processor") -> dict:
    def series(base_rss: float, peak_rss: float, base_cpu: float, n: int = 12) -> list[dict]:
        return [
            {
                "t": round(i * 2.5, 2),
                "rss_mib": round(base_rss + (peak_rss - base_rss) * (i / max(1, n - 1)), 2),
                "cpu_pct": round(base_cpu + (i % 3) * 12.5, 1),
            }
            for i in range(n)
        ]

    return {
        "schema_version": 1,
        "environment": {
            "timestamp_utc": "2026-12-16T19:00:00Z",
            "hostname": "fv-az123-456",
            "os": "Linux 6.8.0 (x86_64)",
            "cpu_model": cpu_model,
            "cpu_cores": 4,
            "ram_gib": 15.62,
            "git_sha": "1a468add20000000000000000000000000000000",
            "git_short_sha": "1a468add2000",
            "git_branch": "main",
            "rustc_version": "rustc 1.100.1 (deadbeef 2026-12-01)",
            "rustc_verbose": "rustc 1.100.1\nhost: x86_64-unknown-linux-gnu",
            "cargo_version": "cargo 1.100.1",
            "forge_version": "forge v0.2.1",
            "forge_backend": "/home/runner/.forge/backend/librustc_codegen_forge.so",
            "forge_policy": "z",
            "cargo_release_profile": "release",
            "build_jobs": 4,
            "github_repository": "VibeSWE/rustkube",
            "github_run_id": "123456789",
            "github_run_number": "42",
            "github_actor": "tester",
        },
        "config": {
            "forge_policy": "z",
            "cargo_release_profile": "release",
            "build_jobs": 4,
            "include_debug_build": True,
            "duration_s": 30.0,
            "concurrency": 8,
            "rounds": 2,
            "import_objects": 8192,
            "import_iterations": 3,
        },
        "builds": {
            "release": {
                "cargo": {
                    "wall_s": 412.5,
                    "cpu_s": 1024.2,
                    "avg_cpu_pct": 248.3,
                    "peak_rss_mib": 6840.0,
                    "mean_rss_mib": 2910.0,
                    "series": series(420.0, 6840.0, 210.0),
                },
                "forge": {
                    "wall_s": 168.4,
                    "cpu_s": 495.8,
                    "avg_cpu_pct": 294.4,
                    "peak_rss_mib": 3420.0,
                    "mean_rss_mib": 1640.0,
                    "series": series(310.0, 3420.0, 260.0),
                    "phases": {
                        "gen_s": 124.2,
                        "train_import_s": 1.1,
                        "train_api_s": 7.4,
                        "use_s": 34.5,
                        "verify_s": 1.2,
                        "whole_program_crates": 182,
                        "pgo_functions": 14820,
                        "pgo_hot": 2190,
                        "pgo_cold": 12630,
                    },
                },
            },
            "debug_cold": {
                "cargo": {"wall_s": 145.2, "cpu_s": 410.5, "peak_rss_mib": 4120.0, "series": []},
                "forge": {"wall_s": 54.8, "cpu_s": 172.3, "peak_rss_mib": 2380.0, "series": []},
            },
            "incremental_bin": {
                "cargo": {"wall_s": 7.4, "cpu_s": 9.8, "peak_rss_mib": 1240.0, "series": []},
                "forge": {"wall_s": 2.1, "cpu_s": 3.4, "peak_rss_mib": 780.0, "series": []},
            },
            "incremental_hot_lib": {
                "cargo": {"wall_s": 3.9, "cpu_s": 4.2, "peak_rss_mib": 620.0, "series": []},
                "forge": {"wall_s": 1.2, "cpu_s": 1.6, "peak_rss_mib": 390.0, "series": []},
            },
        },
        "binary_size": {
            "release": {
                "cargo": {
                    "sha256": "a" * 64,
                    "bytes": 19_200_000,
                    "mib": 18.31,
                    "gzip_bytes": 7_100_000,
                    "gzip_mib": 6.77,
                    "xz_bytes": 4_950_000,
                    "xz_mib": 4.72,
                    "sections_mib": {".text": 11.4, ".rodata": 4.2, ".data": 0.9, ".eh_frame": 1.3, ".bss": 0.2, "other": 0.5},
                    "dynamic_lib_count": 5,
                },
                "forge": {
                    "sha256": "b" * 64,
                    "bytes": 17_800_000,
                    "mib": 16.98,
                    "gzip_bytes": 6_600_000,
                    "gzip_mib": 6.29,
                    "xz_bytes": 4_620_000,
                    "xz_mib": 4.41,
                    "sections_mib": {".text": 10.2, ".rodata": 4.1, ".data": 0.9, ".eh_frame": 1.2, ".bss": 0.2, "other": 0.5},
                    "dynamic_lib_count": 5,
                },
            },
            "debug": {
                "cargo": {"mib": 118.4, "sha256": "c" * 64},
                "forge": {"mib": 84.2, "sha256": "d" * 64},
            },
        },
        "runtime": {
            "api_load": {
                "duration_s": 30.0,
                "concurrency": 8,
                "cargo": {
                    "rounds": 2,
                    "throughput_ops_s": 4120.5,
                    "worst_p99_ms": 6.8,
                    "startup_ready_ms": 148.2,
                    "idle_rss_mib": 34.2,
                    "mean_rss_mib": 58.6,
                    "peak_rss_mib": 64.1,
                    "mean_rss_anon_mib": 41.2,
                    "mean_rss_file_mib": 17.4,
                    "cpu_s": 51.2,
                    "avg_cpu_pct": 170.7,
                    "ops_per_cpu_s": 2414.4,
                    "cpu_ms_per_1k_ops": 414.2,
                    "per_verb": {
                        "create": {"count": 28000, "errors": 0, "p50": 1.9, "p95": 4.2, "p99": 6.8, "mean": 2.2, "max": 18.0},
                        "get": {"count": 28000, "errors": 0, "p50": 0.8, "p95": 1.9, "p99": 3.2, "mean": 0.9, "max": 9.1},
                        "update": {"count": 28000, "errors": 0, "p50": 2.1, "p95": 4.5, "p99": 6.5, "mean": 2.3, "max": 16.0},
                        "list": {"count": 5600, "errors": 0, "p50": 1.5, "p95": 3.1, "p99": 4.9, "mean": 1.7, "max": 11.4},
                        "delete": {"count": 28000, "errors": 0, "p50": 1.7, "p95": 3.7, "p99": 5.8, "mean": 1.9, "max": 14.2},
                    },
                    "series": series(35.0, 64.1, 165.0),
                },
                "forge": {
                    "rounds": 2,
                    "throughput_ops_s": 4485.0,
                    "worst_p99_ms": 6.1,
                    "startup_ready_ms": 139.5,
                    "idle_rss_mib": 32.8,
                    "mean_rss_mib": 55.2,
                    "peak_rss_mib": 60.4,
                    "mean_rss_anon_mib": 39.6,
                    "mean_rss_file_mib": 15.6,
                    "cpu_s": 49.0,
                    "avg_cpu_pct": 163.3,
                    "ops_per_cpu_s": 2745.9,
                    "cpu_ms_per_1k_ops": 364.2,
                    "per_verb": {
                        "create": {"count": 30500, "errors": 0, "p50": 1.7, "p95": 3.8, "p99": 6.1, "mean": 1.9, "max": 15.0},
                        "get": {"count": 30500, "errors": 0, "p50": 0.7, "p95": 1.7, "p99": 2.8, "mean": 0.8, "max": 8.0},
                        "update": {"count": 30500, "errors": 0, "p50": 1.9, "p95": 4.0, "p99": 5.9, "mean": 2.1, "max": 14.1},
                        "list": {"count": 6100, "errors": 0, "p50": 1.3, "p95": 2.8, "p99": 4.4, "mean": 1.5, "max": 10.2},
                        "delete": {"count": 30500, "errors": 0, "p50": 1.5, "p95": 3.3, "p99": 5.2, "mean": 1.7, "max": 12.8},
                    },
                    "series": series(33.0, 60.4, 158.0),
                },
            },
            "api_untrained": {
                "duration_s": 30.0,
                "concurrency": 8,
                "cargo": {
                    "rounds": 2,
                    "throughput_ops_s": 2480.0,
                    "worst_p99_ms": 11.4,
                    "startup_ready_ms": 150.0,
                    "idle_rss_mib": 42.1,
                    "mean_rss_mib": 74.5,
                    "peak_rss_mib": 82.0,
                    "mean_rss_anon_mib": 56.2,
                    "mean_rss_file_mib": 18.3,
                    "cpu_s": 62.4,
                    "avg_cpu_pct": 208.0,
                    "ops_per_cpu_s": 1192.3,
                    "cpu_ms_per_1k_ops": 838.7,
                    "per_verb": {
                        "secret_create": {"count": 15000, "errors": 0, "p50": 2.5, "p95": 6.1, "p99": 9.4, "mean": 2.9, "max": 22.0},
                        "secret_get": {"count": 15000, "errors": 0, "p50": 1.1, "p95": 2.6, "p99": 4.2, "mean": 1.3, "max": 11.0},
                        "secret_delete": {"count": 15000, "errors": 0, "p50": 2.1, "p95": 4.9, "p99": 7.8, "mean": 2.4, "max": 17.5},
                        "cm_patch": {"count": 15000, "errors": 0, "p50": 2.8, "p95": 6.4, "p99": 9.8, "mean": 3.2, "max": 23.0},
                        "cm_list": {"count": 5000, "errors": 0, "p50": 4.1, "p95": 8.4, "p99": 11.4, "mean": 4.5, "max": 24.0},
                        "secret_list": {"count": 3750, "errors": 0, "p50": 3.6, "p95": 7.5, "p99": 10.6, "mean": 4.0, "max": 21.0},
                    },
                    "series": series(42.0, 82.0, 200.0),
                },
                "forge": {
                    "rounds": 2,
                    "throughput_ops_s": 2590.0,
                    "worst_p99_ms": 10.8,
                    "startup_ready_ms": 141.0,
                    "idle_rss_mib": 40.8,
                    "mean_rss_mib": 71.2,
                    "peak_rss_mib": 78.4,
                    "mean_rss_anon_mib": 54.0,
                    "mean_rss_file_mib": 17.2,
                    "cpu_s": 60.1,
                    "avg_cpu_pct": 200.3,
                    "ops_per_cpu_s": 1292.8,
                    "cpu_ms_per_1k_ops": 773.5,
                    "per_verb": {
                        "secret_create": {"count": 15600, "errors": 0, "p50": 2.3, "p95": 5.7, "p99": 8.9, "mean": 2.7, "max": 20.1},
                        "secret_get": {"count": 15600, "errors": 0, "p50": 1.0, "p95": 2.4, "p99": 4.0, "mean": 1.2, "max": 10.5},
                        "secret_delete": {"count": 15600, "errors": 0, "p50": 2.0, "p95": 4.6, "p99": 7.4, "mean": 2.3, "max": 16.0},
                        "cm_patch": {"count": 15600, "errors": 0, "p50": 2.6, "p95": 6.1, "p99": 9.3, "mean": 3.0, "max": 21.2},
                        "cm_list": {"count": 5200, "errors": 0, "p50": 3.9, "p95": 7.9, "p99": 10.8, "mean": 4.3, "max": 22.8},
                        "secret_list": {"count": 3900, "errors": 0, "p50": 3.4, "p95": 7.1, "p99": 10.1, "mean": 3.8, "max": 20.4},
                    },
                    "series": series(40.8, 78.4, 195.0),
                },
            },
            "snapshot_import": {
                "objects": 8192,
                "fixture_mib": 4.18,
                "iterations": 3,
                "checkpoint_parity_ok": True,
                "checkpoint_sha256": "e" * 64,
                "cargo": {"wall_ms": {"median": 410.0, "mean": 412.0, "min": 405.0, "max": 421.0}, "objects_per_s": 19980.5, "mib_per_s": 10.2, "cpu_s": 0.40, "peak_rss_mib": 46.5},
                "forge": {"wall_ms": {"median": 385.0, "mean": 387.0, "min": 380.0, "max": 396.0}, "objects_per_s": 21277.9, "mib_per_s": 10.86, "cpu_s": 0.37, "peak_rss_mib": 44.2},
            },
            "cli_ops": {
                "features_cold_start": {
                    "iterations": 15,
                    "cargo": {"wall_ms": {"median": 9.4, "mean": 9.6, "min": 8.8, "max": 11.2}},
                    "forge": {"wall_ms": {"median": 8.8, "mean": 9.0, "min": 8.3, "max": 10.5}},
                },
                "ha_pki_3voter": {
                    "iterations": 5,
                    "cargo": {"wall_ms": {"median": 54.2, "mean": 55.1, "min": 52.0, "max": 58.3}, "cpu_s": 0.052, "peak_rss_mib": 14.2},
                    "forge": {"wall_ms": {"median": 51.8, "mean": 52.4, "min": 50.1, "max": 55.0}, "cpu_s": 0.049, "peak_rss_mib": 13.5},
                },
            },
        },
    }


class BenchParsersTest(unittest.TestCase):
    def test_parse_proc_status_memory(self) -> None:
        raw = (
            "Name:\trustkube\n"
            "VmHWM:\t   65536 kB\n"
            "VmRSS:\t   51200 kB\n"
            "RssAnon:\t   32768 kB\n"
            "RssFile:\t   18432 kB\n"
        )
        mem = bench.parse_proc_status_memory(raw)
        self.assertEqual(mem, {"VmRSS": 51200, "VmHWM": 65536, "RssAnon": 32768, "RssFile": 18432})

    def test_parse_proc_stat_with_parens_and_spaces_in_comm(self) -> None:
        # 20 fields after ') ' -> index 1=ppid, 2=pgrp, 11=utime, 12=stime, 19=starttime
        after = ["S", "100", "200", "200", "0", "-1", "0", "0", "0", "0", "0", "450", "55", "0", "0", "20", "0", "4", "0", "98765"]
        line = "4321 (weird (proc) name) " + " ".join(after)
        st = bench.parse_proc_stat(line)
        self.assertIsNotNone(st)
        assert st is not None
        self.assertEqual(st["pid"], 4321)
        self.assertEqual(st["ppid"], 100)
        self.assertEqual(st["pgrp"], 200)
        self.assertEqual(st["utime"], 450)
        self.assertEqual(st["stime"], 55)
        self.assertEqual(st["starttime"], 98765)

    def test_parse_readelf_sections(self) -> None:
        sample = """
Section Headers:
  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al
  [ 0]                   NULL            0000000000000000 000000 000000 00      0   0  0
  [14] .text             PROGBITS        0000000000100000 100000 100000 00  AX  0   0 16
  [15] .text.hot         PROGBITS        0000000000200000 200000 010000 00  AX  0   0 16
  [16] .rodata           PROGBITS        0000000000300000 300000 020000 00   A  0   0 16
  [17] .eh_frame         PROGBITS        0000000000320000 320000 008000 00   A  0   0  8
  [21] .data.rel.ro      PROGBITS        0000000000400000 400000 004000 00  WA  0   0 16
  [24] .bss              NOBITS          0000000000410000 410000 002000 00  WA  0   0 16
  [25] .dynstr           STRTAB          0000000000002000 002000 001000 00   A  0   0  1
"""
        sec = bench.parse_readelf_sections(sample)
        self.assertEqual(sec[".text"], 0x110000)
        self.assertEqual(sec[".rodata"], 0x020000)
        self.assertEqual(sec[".eh_frame"], 0x008000)
        self.assertEqual(sec[".data"], 0x004000)
        self.assertEqual(sec[".bss"], 0x002000)
        self.assertEqual(sec["other"], 0x001000)

    def test_downsample_preserves_endpoints_and_peak(self) -> None:
        pts = [{"t": float(i), "rss_mib": 10.0 + (500.0 if i == 42 else 0.0), "cpu_pct": 10.0} for i in range(200)]
        reduced = bench.downsample_series(pts, max_points=30)
        self.assertEqual(len(reduced), 30)
        self.assertEqual(reduced[0]["t"], 0.0)
        self.assertEqual(reduced[-1]["t"], 199.0)
        self.assertEqual(max(p["rss_mib"] for p in reduced), 510.0)

    def test_interleave_and_clean_env(self) -> None:
        self.assertEqual(bench.interleave_order(3), [["cargo", "forge"], ["forge", "cargo"], ["cargo", "forge"]])
        cleaned = bench.make_clean_env({
            "PATH": "/usr/bin",
            "CI": "true",
            "CARGO_TARGET_DIR": "/tmp/x",
            "FORGE_STORE_S3_BUCKET": "secret",
            "FORGE_PGO_USE": "/tmp/p",
        })
        self.assertEqual(cleaned, {"PATH": "/usr/bin"})

    def test_run_monitored_smoke(self) -> None:
        res = bench.run_monitored(
            [sys.executable, "-c", "import time; x = bytearray(1024*1024); time.sleep(0.15); print(len(x))"],
            env=dict(os.environ),
            cwd=HERE,
            interval_s=0.05,
        )
        self.assertGreater(res["wall_s"], 0.1)
        self.assertEqual(res["stdout"].strip(), "1048576")
        if sys.platform.startswith("linux"):
            self.assertGreater(res["peak_rss_mib"], 0.0)

    def test_parse_args_validation(self) -> None:
        parsed = bench.parse_args(["--out-dir", "/tmp/out", "--forge-policy", "mixed", "--include-debug-build"])
        self.assertEqual(parsed.forge_policy, "mixed")
        self.assertTrue(parsed.include_debug_build)
        with open(os.devnull, "w") as devnull:
            old_err, sys.stderr = sys.stderr, devnull
            try:
                for bad in (
                    ["--out-dir", "/tmp/out", "--build-jobs", "0"],
                    ["--out-dir", "/tmp/out", "--duration", "-1"],
                    ["--out-dir", "/tmp/out", "--rounds", "0"],
                ):
                    with self.assertRaises(SystemExit):
                        bench.parse_args(bad)
            finally:
                sys.stderr = old_err


class ReportRenderTest(unittest.TestCase):
    def test_delta_info(self) -> None:
        self.assertEqual(report.delta_info(100.0, 50.0, higher_is_better=False)["winner"], "forge")
        self.assertEqual(report.delta_info(100.0, 150.0, higher_is_better=True)["winner"], "forge")
        self.assertEqual(report.delta_info(100.0, 100.5, higher_is_better=True)["winner"], "tie")
        self.assertEqual(report.delta_info(100.0, 80.0, higher_is_better=True)["winner"], "cargo")

    def test_html_report_self_contained_with_graphs_and_descriptions(self) -> None:
        data = sample_results(cpu_model='Evil <script>alert("xss")</script> CPU')
        html_out = report.render_html(data)

        self.assertTrue(html_out.startswith("<!doctype html>"))
        # Zero external script/stylesheet references (must work fully offline)
        self.assertNotIn('<script src="http', html_out)
        self.assertNotIn('<link rel="stylesheet" href="http', html_out)
        # Escaped untrusted metadata
        self.assertNotIn('<script>alert("xss")</script>', html_out)
        self.assertIn('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;', html_out)
        # Contains multiple inline SVG charts and plain-English descriptions
        self.assertGreaterEqual(html_out.count("<svg "), 10)
        self.assertGreaterEqual(html_out.count("<b>What this represents:</b>"), 10)
        # Covers all 6 sections
        for heading in (
            "1. Build Speed",
            "2. Binary Size",
            "3. Runtime Throughput",
            "4. API Tail Latency",
            "5. Runtime Memory",
            "6. Startup, CLI Cold-Start",
        ):
            self.assertIn(heading, html_out)

    def test_markdown_summary_and_cli_roundtrip(self) -> None:
        data = sample_results()
        md = report.render_markdown_summary(data)
        self.assertIn("Cargo/LLVM vs Forge Benchmark Report", md)
        self.assertIn("Release build wall time", md)
        self.assertIn("API throughput (untrained)", md)
        self.assertIn("PASS", md)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            inp = t / "results.json"
            html_p = t / "out.html"
            md_p = t / "summary.md"
            inp.write_text(json.dumps(data), encoding="utf-8")
            rc = report.main(["--input", str(inp), "--html-out", str(html_p), "--md-out", str(md_p)])
            self.assertEqual(rc, 0)
            self.assertTrue(html_p.is_file() and html_p.stat().st_size > 10_000)
            self.assertTrue(md_p.is_file() and "Cargo / LLVM" in md_p.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
