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
            "forge_version": "forge v0.2.3",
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
                "cargo": {"wall_s": 7.4, "cargo_finished_s": 7.1, "wrapper_overhead_s": 0.3, "cpu_s": 9.8, "peak_rss_mib": 1240.0, "series": []},
                "forge": {
                    "wall_s": 2.1, "cargo_finished_s": 1.8, "wrapper_overhead_s": 0.3,
                    "forge_store": {"hits": 0, "compiled": 1, "added": 1},
                    "cpu_s": 3.4, "peak_rss_mib": 780.0, "series": [],
                },
            },
            "incremental_bin_warm": {
                "cargo": {"wall_s": 3.0, "cargo_finished_s": 2.82, "wrapper_overhead_s": 0.18, "cpu_s": 3.6, "peak_rss_mib": 1100.0, "series": []},
                "forge": {
                    "wall_s": 1.9, "cargo_finished_s": 1.65, "wrapper_overhead_s": 0.25,
                    "forge_store": {"hits": 0, "compiled": 1, "added": 0},
                    "cpu_s": 2.9, "peak_rss_mib": 720.0, "series": [],
                },
            },
            "incremental_hot_lib": {
                "cargo": {"wall_s": 3.9, "cargo_finished_s": 3.7, "wrapper_overhead_s": 0.2, "cpu_s": 4.2, "peak_rss_mib": 620.0, "series": []},
                "forge": {
                    "wall_s": 1.6, "cargo_finished_s": 1.28, "wrapper_overhead_s": 0.32,
                    "forge_store": {"hits": 0, "compiled": 1, "added": 1},
                    "cpu_s": 1.6, "peak_rss_mib": 390.0, "series": [],
                },
            },
            "incremental_hot_lib_warm": {
                "cargo": {"wall_s": 1.4, "cargo_finished_s": 1.35, "wrapper_overhead_s": 0.05, "cpu_s": 1.2, "peak_rss_mib": 380.0, "series": []},
                "forge": {
                    "wall_s": 1.3, "cargo_finished_s": 1.05, "wrapper_overhead_s": 0.25,
                    "forge_store": {"hits": 0, "compiled": 1, "added": 0},
                    "cpu_s": 1.1, "peak_rss_mib": 350.0, "series": [],
                },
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
                    "sections_exact_bytes": {".text": 11_953_766, ".rodata": 4_404_019, ".eh_frame": 1_363_148, ".data.rel.ro": 943_718},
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
                    "sections_exact_bytes": {".text": 10_695_475, ".rodata": 4_299_161, ".eh_frame": 1_258_291, ".data.rel.ro": 943_718},
                    "dynamic_lib_count": 5,
                },
            },
            "debug": {
                "cargo": {
                    "mib": 467.8,
                    "xz_mib": 47.52,
                    "sha256": "c" * 64,
                    "sections_mib": {
                        ".text": 124.6, ".rodata": 3.3, ".data": 6.9, ".eh_frame": 28.5,
                        ".debug_info": 180.0, ".debug_str": 70.0, ".debug_line": 30.0,
                        ".debug_other": 12.0, ".symtab_strtab": 10.0, "other": 2.5,
                    },
                    "sections_exact_bytes": {
                        ".debug_info": 188_743_680, ".text": 130_652_569, ".debug_str": 73_400_320,
                        ".debug_line": 31_457_280, ".eh_frame": 29_884_416,
                    },
                },
                "forge": {
                    "mib": 615.5,
                    "xz_mib": 47.65,
                    "sha256": "d" * 64,
                    "sections_mib": {
                        ".text": 111.7, ".rodata": 3.4, ".data": 2.5, ".eh_frame": 31.1,
                        ".debug_info": 300.0, ".debug_str": 95.0, ".debug_line": 45.0,
                        ".debug_other": 15.0, ".symtab_strtab": 9.3, "other": 2.5,
                    },
                    "sections_exact_bytes": {
                        ".debug_info": 314_572_800, ".text": 117_125_939, ".debug_str": 99_614_720,
                        ".debug_line": 47_185_920, ".eh_frame": 32_610_713,
                    },
                },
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
                    "os_ops": {
                        "minflt_per_1k_ops": 12.5,
                        "ctxt_switches_per_1k_ops": 480.0,
                        "syscalls_per_1k_ops": 2400.0,
                        "io_kib_per_1k_ops": 1024.0,
                        "minflt": 1500,
                        "majflt": 0,
                        "ctxt_switches": 57600,
                        "syscalls": 288000,
                    },
                    "pmu": {
                        "instructions_per_op": 640_000.0,
                        "cycles_per_op": 320_000.0,
                        "ipc": 2.0,
                        "branch_miss_pct": 1.15,
                        "l1_icache_misses_per_1k_ops": 950.0,
                    },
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
                    "os_ops": {
                        "minflt_per_1k_ops": 11.0,
                        "ctxt_switches_per_1k_ops": 445.0,
                        "syscalls_per_1k_ops": 2350.0,
                        "io_kib_per_1k_ops": 1010.0,
                        "minflt": 1400,
                        "majflt": 0,
                        "ctxt_switches": 56000,
                        "syscalls": 295000,
                    },
                    "pmu": {
                        "instructions_per_op": 585_000.0,
                        "cycles_per_op": 275_000.0,
                        "ipc": 2.13,
                        "branch_miss_pct": 0.98,
                        "l1_icache_misses_per_1k_ops": 880.0,
                    },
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
            "instruction_counts": {
                "cachegrind": {
                    "available": True,
                    "version": "valgrind-3.22.0",
                    "reason": "",
                    "snapshot_import": {
                        "objects": 512,
                        "checkpoint_parity_ok": True,
                        "cargo": {
                            "ir": 128_000_000, "i1mr": 256_000, "ilmr": 12_000,
                            "data_refs": 64_000_000, "d1_misses": 1_280_000,
                            "branches": 20_000_000, "branch_misses": 240_000,
                            "l1_i_miss_pct": 0.2, "l1_d_miss_pct": 2.0, "branch_miss_pct": 1.2,
                            "ir_per_object": 250_000.0, "i1mr_per_1k_objects": 500_000.0,
                            "data_refs_per_object": 125_000.0, "branch_misses_per_object": 468.75,
                        },
                        "forge": {
                            "ir": 116_000_000, "i1mr": 220_000, "ilmr": 10_500,
                            "data_refs": 59_000_000, "d1_misses": 1_120_000,
                            "branches": 18_500_000, "branch_misses": 195_000,
                            "l1_i_miss_pct": 0.1897, "l1_d_miss_pct": 1.8983, "branch_miss_pct": 1.0541,
                            "ir_per_object": 226_562.5, "i1mr_per_1k_objects": 429_687.5,
                            "data_refs_per_object": 115_234.4, "branch_misses_per_object": 380.86,
                        },
                    },
                    "ha_pki_3voter": {
                        "cargo": {"ir": 45_000_000, "i1mr": 90_000, "l1_i_miss_pct": 0.2, "l1_d_miss_pct": 1.5, "branch_miss_pct": 0.9},
                        "forge": {"ir": 42_000_000, "i1mr": 84_000, "l1_i_miss_pct": 0.2, "l1_d_miss_pct": 1.4, "branch_miss_pct": 0.85},
                    },
                },
                "perf_stat": {
                    "available": True,
                    "events": bench.PERF_STAT_EVENTS,
                    "reason": "",
                    "snapshot_import": {
                        "objects": 8192,
                        "cargo": {"instructions": 2_000_000_000, "cycles": 1_000_000_000, "ipc": 2.0, "instructions_per_object": 244_140.6, "cycles_per_object": 122_070.3},
                        "forge": {"instructions": 1_820_000_000, "cycles": 860_000_000, "ipc": 2.116, "instructions_per_object": 222_168.0, "cycles_per_object": 104_980.5},
                    },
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
        # 20 fields after ') ' -> index 1=ppid, 2=pgrp, 7=minflt, 9=majflt, 11=utime, 12=stime, 19=starttime
        after = ["S", "100", "200", "200", "0", "-1", "0", "1234", "0", "7", "0", "450", "55", "0", "0", "20", "0", "4", "0", "98765"]
        line = "4321 (weird (proc) name) " + " ".join(after)
        st = bench.parse_proc_stat(line)
        self.assertIsNotNone(st)
        assert st is not None
        self.assertEqual(st["pid"], 4321)
        self.assertEqual(st["ppid"], 100)
        self.assertEqual(st["pgrp"], 200)
        self.assertEqual(st["minflt"], 1234)
        self.assertEqual(st["majflt"], 7)
        self.assertEqual(st["utime"], 450)
        self.assertEqual(st["stime"], 55)
        self.assertEqual(st["starttime"], 98765)

    def test_parse_proc_op_counters_and_diff(self) -> None:
        ctxt = bench.parse_proc_status_ctxt("voluntary_ctxt_switches:\t1200\nnonvoluntary_ctxt_switches:\t35\n")
        self.assertEqual(ctxt, {"voluntary_ctxt_switches": 1200, "nonvoluntary_ctxt_switches": 35})
        io_c = bench.parse_proc_io("rchar: 40960\nwchar: 20480\nsyscr: 500\nsyscw: 250\nread_bytes: 0\nwrite_bytes: 4096\n")
        self.assertEqual(io_c["syscr"], 500)
        self.assertEqual(io_c["wchar"], 20480)
        pre = {"minflt": 100, "majflt": 0, "voluntary_ctxt_switches": 200, "nonvoluntary_ctxt_switches": 10, "syscr": 100, "syscw": 50, "rchar": 1024, "wchar": 1024, "read_bytes": 0, "write_bytes": 0}
        post = {"minflt": 350, "majflt": 2, "voluntary_ctxt_switches": 1200, "nonvoluntary_ctxt_switches": 60, "syscr": 2100, "syscw": 1050, "rchar": 1024 + 512 * 1024, "wchar": 1024 + 512 * 1024, "read_bytes": 0, "write_bytes": 8192}
        diff = bench.diff_proc_op_counters(pre, post, ops=2000)
        self.assertEqual(diff["minflt"], 250)
        self.assertEqual(diff["minflt_per_1k_ops"], 125.0)
        self.assertEqual(diff["ctxt_switches_per_1k_ops"], 525.0)
        self.assertEqual(diff["syscalls_per_1k_ops"], 1500.0)
        self.assertEqual(diff["io_kib_per_1k_ops"], 512.0)

    def test_parse_cachegrind_out(self) -> None:
        sample = (
            "# callgrind format\n"
            "events: Ir I1mr ILmr Dr D1mr DLmr Dw D1mw DLmw Bc Bcm Bi Bim\n"
            "fl=src/main.rs\n"
            "summary: 1000000 2000 100 400000 5000 200 100000 3000 50 150000 1500 5000 100\n"
        )
        cg = bench.parse_cachegrind_out(sample)
        self.assertEqual(cg["ir"], 1_000_000)
        self.assertEqual(cg["i1mr"], 2_000)
        self.assertEqual(cg["data_refs"], 500_000)
        self.assertEqual(cg["d1_misses"], 8_000)
        self.assertEqual(cg["branches"], 155_000)
        self.assertEqual(cg["branch_misses"], 1_600)
        self.assertAlmostEqual(cg["l1_i_miss_pct"], 0.2, places=4)
        self.assertAlmostEqual(cg["l1_d_miss_pct"], 1.6, places=4)
        with self.assertRaises(ValueError):
            bench.parse_cachegrind_out("events: Ir\n")

    def test_parse_perf_stat_csv_hybrid_and_standard(self) -> None:
        hybrid = (
            "<not counted>,,cpu_atom/instructions/u,0,0.00,,\n"
            "157745,,cpu_core/instructions/u,671545,100.00,,\n"
            "10000,,cpu_atom/instructions/u,50000,100.00,,\n"
            "83872,,cpu_core/cycles/u,671545,100.00,,\n"
            "32482,,cpu_core/branches/u,671545,100.00,,\n"
            "649,,cpu_core/branch-misses/u,671545,100.00,,\n"
            "5648,,cpu_core/L1-icache-load-misses/u,671545,100.00,,\n"
        )
        p = bench.parse_perf_stat_csv(hybrid)
        self.assertEqual(p["instructions"], 167745)
        self.assertEqual(p["cycles"], 83872)
        self.assertAlmostEqual(p["ipc"], 2.0, places=2)
        self.assertEqual(p["branches"], 32482)
        self.assertEqual(p["branch_misses"], 649)
        self.assertEqual(p["l1_icache_load_misses"], 5648)

        standard = "500000,,instructions:u,1000,100.00,,\n250000,,cycles:u,1000,100.00,,\n"
        ps = bench.parse_perf_stat_csv(standard)
        self.assertEqual(ps["instructions"], 500000)
        self.assertEqual(ps["ipc"], 2.0)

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
  [26] .debug_info       PROGBITS        0000000000000000 420000 050000 00      0   0  1
  [27] .debug_str        PROGBITS        0000000000000000 470000 020000 01  MS  0   0  1
  [28] .debug_line       PROGBITS        0000000000000000 490000 010000 00      0   0  1
  [29] .debug_abbrev     PROGBITS        0000000000000000 4a0000 005000 00      0   0  1
  [30] .symtab           SYMTAB          0000000000000000 4a5000 003000 18     31  10  8
  [31] .strtab           STRTAB          0000000000000000 4a8000 002000 00      0   0  1
"""
        sec = bench.parse_readelf_sections(sample)
        self.assertEqual(sec[".text"], 0x110000)
        self.assertEqual(sec[".rodata"], 0x020000)
        self.assertEqual(sec[".eh_frame"], 0x008000)
        self.assertEqual(sec[".data"], 0x004000)
        self.assertEqual(sec[".bss"], 0x002000)
        self.assertEqual(sec[".debug_info"], 0x050000)
        self.assertEqual(sec[".debug_str"], 0x020000)
        self.assertEqual(sec[".debug_line"], 0x010000)
        self.assertEqual(sec[".debug_other"], 0x005000)
        self.assertEqual(sec[".symtab_strtab"], 0x005000)
        self.assertEqual(sec["other"], 0x001000)

        exact = bench.parse_readelf_all_sections(sample)
        self.assertEqual(exact[".text"], 0x100000)
        self.assertEqual(exact[".debug_info"], 0x050000)
        self.assertEqual(exact[".debug_abbrev"], 0x005000)
        self.assertEqual(list(exact.keys())[0], ".text")

    def test_parse_build_log_and_attach_metrics(self) -> None:
        log = (
            "\x1b[1m\x1b[92m   Compiling\x1b[0m rk-wire v0.0.1\n"
            "\x1b[1m\x1b[92m    Finished\x1b[0m `dev` profile [unoptimized + debuginfo] target(s) in 1m 02.35s\n"
            "forge: 4 units from the store, 1 compiled (1 added to the store)\n"
        )
        parsed = bench.parse_build_log(log)
        self.assertEqual(parsed["cargo_finished_s"], 62.35)
        self.assertEqual(parsed["forge_store"], {"hits": 4, "compiled": 1, "added": 1})

        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / "build.log"
            lp.write_text("    Finished `dev` profile target(s) in 1.28s\nforge: 0 units from the store, 1 compiled\n", encoding="utf-8")
            res = bench.attach_build_log_metrics({"wall_s": 1.61}, lp)
            self.assertEqual(res["cargo_finished_s"], 1.28)
            self.assertEqual(res["wrapper_overhead_s"], 0.33)
            self.assertEqual(res["forge_store"], {"hits": 0, "compiled": 1, "added": 0})

    def test_downsample_preserves_endpoints_and_peak(self) -> None:
        pts = [{"t": float(i), "rss_mib": 10.0 + (500.0 if i == 42 else 0.0), "cpu_pct": 10.0} for i in range(200)]
        reduced = bench.downsample_series(pts, max_points=30)
        self.assertEqual(len(reduced), 30)
        self.assertEqual(reduced[0]["t"], 0.0)
        self.assertEqual(reduced[-1]["t"], 199.0)
        self.assertEqual(max(p["rss_mib"] for p in reduced), 510.0)

    def test_interleave_and_clean_env(self) -> None:
        self.assertEqual(bench.interleave_order(3), [["cargo", "forge"], ["forge", "cargo"], ["cargo", "forge"]])
        order3 = bench.interleave_order(4, ("cargo", "cargo_pgo", "forge"))
        self.assertEqual(
            order3,
            [
                ["cargo", "cargo_pgo", "forge"],
                ["forge", "cargo_pgo", "cargo"],
                ["cargo_pgo", "forge", "cargo"],
                ["cargo", "forge", "cargo_pgo"],
            ],
        )
        cleaned = bench.make_clean_env({
            "PATH": "/usr/bin",
            "CI": "true",
            "GITHUB_ACTIONS": "true",
            "CONTINUOUS_INTEGRATION": "true",
            "CARGO_TARGET_DIR": "/tmp/x",
            "FORGE_STORE_INCREMENTAL": "0",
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
        parsed = bench.parse_args([
            "--out-dir", "/tmp/out", "--forge-policy", "mixed",
            "--cargo-target-cpu", "x86-64-v2", "--include-cargo-pgo",
            "--include-debug-build", "--incremental-iterations", "7",
            "--warmup", "2.5", "--pki-iterations", "11", "--pin-cpus", "--use-tmpfs",
            "--include-instruction-counts", "--cachegrind-objects", "256",
        ])
        self.assertEqual(parsed.forge_policy, "mixed")
        self.assertEqual(parsed.cargo_target_cpu, "x86-64-v2")
        self.assertTrue(parsed.include_cargo_pgo)
        self.assertTrue(parsed.include_debug_build)
        self.assertEqual(parsed.incremental_iterations, 7)
        self.assertEqual(parsed.warmup, 2.5)
        self.assertEqual(parsed.pki_iterations, 11)
        self.assertTrue(parsed.pin_cpus)
        self.assertTrue(parsed.use_tmpfs)
        self.assertTrue(parsed.include_instruction_counts)
        self.assertEqual(parsed.cachegrind_objects, 256)
        defaults = bench.parse_args(["--out-dir", "/tmp/out"])
        self.assertEqual(defaults.rounds, 6)
        self.assertEqual(defaults.duration, 20.0)
        self.assertEqual(defaults.warmup, 3.0)
        self.assertEqual(defaults.import_iterations, 15)
        self.assertEqual(defaults.incremental_iterations, 5)
        with open(os.devnull, "w") as devnull:
            old_err, sys.stderr = sys.stderr, devnull
            try:
                for bad in (
                    ["--out-dir", "/tmp/out", "--build-jobs", "0"],
                    ["--out-dir", "/tmp/out", "--duration", "-1"],
                    ["--out-dir", "/tmp/out", "--warmup", "-0.5"],
                    ["--out-dir", "/tmp/out", "--rounds", "0"],
                    ["--out-dir", "/tmp/out", "--incremental-iterations", "0"],
                    ["--out-dir", "/tmp/out", "--pki-iterations", "0"],
                    ["--out-dir", "/tmp/out", "--cachegrind-objects", "0"],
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

    def test_bootstrap_ci_and_three_way_report(self) -> None:
        agg = bench.aggregate_numeric([10.0, 12.0, 14.0, 16.0, 18.0])
        self.assertEqual(agg["n"], 5)
        self.assertEqual(agg["iqr"], 4.0)
        self.assertLessEqual(agg["ci95_low"], agg["median"])
        self.assertGreaterEqual(agg["ci95_high"], agg["median"])

        sig = report.compare_samples_pct([100, 101, 99, 100, 102, 98], [120, 121, 119, 122, 118, 120])
        assert sig is not None
        self.assertTrue(sig["significant"])
        self.assertGreater(sig["ci95_low"], 10.0)

        noisy = report.fmt_delta_with_ci(
            100.0, 104.0, higher_is_better=True,
            cargo_samples=[90, 100, 110, 95, 105],
            forge_samples=[92, 104, 112, 96, 108],
        )
        self.assertIn("95% CI", noisy)
        self.assertIn("~noise", noisy)

        data = sample_results()
        data["environment"]["forge_version"] = "forge v0.2.3\ncargo 1.100.1"
        data["config"].update({
            "cargo_target_cpu": "x86-64-v2",
            "include_cargo_pgo": True,
            "warmup_s": 3.0,
            "use_tmpfs": True,
            "cpu_pinning": {"enabled": True, "server_cpus": [0, 1], "client_cpus": [2, 3]},
        })
        data["builds"]["release"]["cargo_pgo"] = {"wall_s": 600.0, "cpu_s": 900.0, "peak_rss_mib": 5100.0}
        data["binary_size"]["release"]["cargo_pgo"] = {"mib": 43.2, "xz_mib": 12.4, "sha256": "e" * 64, "dynamic_lib_count": 3}
        data["runtime"]["api_load"]["cargo_pgo"] = dict(data["runtime"]["api_load"]["cargo"], throughput_ops_s=4500.0)
        data["runtime"]["api_untrained"]["cargo_pgo"] = dict(data["runtime"]["api_untrained"]["cargo"], throughput_ops_s=3100.0)
        data["runtime"]["snapshot_import"]["cargo_pgo"] = dict(data["runtime"]["snapshot_import"]["cargo"], objects_per_s=82000.0)
        md = report.render_markdown_summary(data)
        self.assertIn("forge v0.2.3 · cargo 1.100.1", md)
        self.assertIn("3-Way Comparison: Cargo (no PGO) vs Cargo (LLVM PGO) vs Forge (PGO)", md)
        self.assertIn("x86-64-v2", md)
        html_out = report.render_html(data)
        self.assertIn("3-Way Comparison: Cargo (no PGO) vs Cargo (LLVM PGO) vs Forge (PGO)", html_out)
        self.assertIn("pin_cpus=True", html_out)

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
        # Contains multiple inline SVG charts, deep-dive drawers, and plain-English descriptions
        self.assertGreaterEqual(html_out.count("<svg "), 15)
        self.assertGreaterEqual(html_out.count("<b>What this represents:</b>"), 15)
        self.assertIn("Incremental Rebuild Split", html_out)
        self.assertIn("ELF &amp; DWARF Section Composition (Debug Binary)", html_out)
        self.assertIn("Deep-Dive: Exact ELF Section Diff", html_out)
        self.assertIn("Deep-Dive: Build Compile/Link Time vs Wrapper", html_out)
        self.assertIn("Copy-Ready Diagnostics Summary (Markdown)", html_out)
        self.assertIn(".debug_info", html_out)
        self.assertIn("Deterministic Instructions, Cache &amp; Branches (Cachegrind)", html_out)
        self.assertIn("Kernel &amp; OS Operations per 1,000 Requests", html_out)
        self.assertIn("Hardware PMU Counters", html_out)
        # Covers all 7 sections
        for heading in (
            "1. Build Speed",
            "2. Binary Size",
            "3. Runtime Throughput",
            "4. API Tail Latency",
            "5. Runtime Memory",
            "6. Startup, CLI Cold-Start",
            "7. Instruction Counts",
        ):
            self.assertIn(heading, html_out)

    def test_diagnostics_markdown_and_backwards_compat(self) -> None:
        data = sample_results()
        diag = report.render_diagnostics_markdown(data)
        self.assertIn("Build Wall Time vs Compile/Link & Wrapper Overhead", diag)
        self.assertIn("Debug Binary ELF & DWARF Section Deltas", diag)
        self.assertIn("`.debug_info`", diag)
        self.assertIn("Deterministic Instruction & Cache Counts", diag)
        self.assertIn("Server Kernel Operations", diag)

        # PMU unavailable fallback notice
        no_pmu = sample_results()
        no_pmu["runtime"]["instruction_counts"]["perf_stat"] = {"available": False, "reason": "blocked by hypervisor"}
        no_pmu["runtime"]["api_load"]["cargo"].pop("pmu", None)
        no_pmu["runtime"]["api_load"]["forge"].pop("pmu", None)
        no_pmu_html = report.render_html(no_pmu)
        self.assertIn("Unavailable on Host", no_pmu_html)
        self.assertIn("blocked by hypervisor", no_pmu_html)

        # Backwards compatibility with older JSON lacking warm edits, exact ELF sections, and Section 7
        legacy = sample_results()
        legacy["builds"].pop("incremental_bin_warm", None)
        legacy["builds"].pop("incremental_hot_lib_warm", None)
        for k in ("incremental_bin", "incremental_hot_lib"):
            for t in ("cargo", "forge"):
                legacy["builds"][k][t].pop("cargo_finished_s", None)
                legacy["builds"][k][t].pop("wrapper_overhead_s", None)
                legacy["builds"][k][t].pop("forge_store", None)
        legacy["binary_size"]["debug"] = {"cargo": {"mib": 118.4, "sha256": "c" * 64}, "forge": {"mib": 84.2, "sha256": "d" * 64}}
        legacy["binary_size"]["release"]["cargo"].pop("sections_exact_bytes", None)
        legacy["binary_size"]["release"]["forge"].pop("sections_exact_bytes", None)
        legacy["runtime"].pop("instruction_counts", None)
        legacy["runtime"]["api_load"]["cargo"].pop("os_ops", None)
        legacy["runtime"]["api_load"]["forge"].pop("os_ops", None)
        legacy["runtime"]["api_load"]["cargo"].pop("pmu", None)
        legacy["runtime"]["api_load"]["forge"].pop("pmu", None)
        legacy_html = report.render_html(legacy)
        self.assertTrue(legacy_html.startswith("<!doctype html>"))
        self.assertNotIn("ELF &amp; DWARF Section Composition (Debug Binary)", legacy_html)
        self.assertNotIn("7. Instruction Counts", legacy_html)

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
