#!/usr/bin/env python3
"""Comprehensive unit and integration test suite for tools/baseline-harness/measure.py."""

from __future__ import annotations

import http.server
import io
import json
import math
import os
import pathlib
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HARNESS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HARNESS_DIR))

import measure  # noqa: E402


class _MockMetricsHandler(http.server.BaseHTTPRequestHandler):
    """Serves dynamic K3s or RustKube Prometheus metrics that advance on each scrape."""

    server_version = "MockMetrics/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        state = self.server.mock_state  # type: ignore[attr-defined]
        if self.path == "/healthz":
            time.sleep(state.get("probe_delay", 0.002))
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path != "/metrics":
            self.send_response(404)
            self.end_headers()
            return

        with state["lock"]:
            state["scrapes"] += 1
            n = state["scrapes"]
            mode = state["mode"]

        if mode == "k3s":
            # Simulate K3s Go alloc churn (~4.4 MiB/s), 3/s PLEG relists, slow writes
            alloc_total = 1_000_000_000 + n * 4_500_000
            pleg_count = 1000 + n * 3
            write_le_005 = 50 + n * 2
            write_le_05 = 80 + n * 4
            write_le_5 = 98 + n * 9
            write_inf = 100 + n * 10
            etcd_le_005 = 40 + n * 2
            etcd_le_05 = 70 + n * 4
            etcd_le_5 = 97 + n * 9
            etcd_inf = 100 + n * 10
            text = f"""# HELP apiserver_request_duration_seconds Latency
# TYPE apiserver_request_duration_seconds histogram
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.05"}} {write_le_005}
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.5"}} {write_le_05}
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="5.0"}} {write_le_5}
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="+Inf"}} {write_inf}
apiserver_request_duration_seconds_bucket{{verb="GET",resource="pods",le="0.01"}} {200 + n * 20}
apiserver_request_duration_seconds_bucket{{verb="GET",resource="pods",le="0.05"}} {240 + n * 25}
apiserver_request_duration_seconds_bucket{{verb="GET",resource="pods",le="+Inf"}} {250 + n * 25}
apiserver_request_duration_seconds_bucket{{verb="WATCH",resource="pods",le="60.0"}} {10 + n}
apiserver_request_duration_seconds_bucket{{verb="WATCH",resource="pods",le="+Inf"}} {50 + n * 5}
apiserver_request_total{{verb="POST",code="201"}} {100 + n * 10}
apiserver_request_total{{verb="POST",code="500"}} {5 + n}
etcd_request_duration_seconds_bucket{{operation="update",le="0.05"}} {etcd_le_005}
etcd_request_duration_seconds_bucket{{operation="update",le="0.5"}} {etcd_le_05}
etcd_request_duration_seconds_bucket{{operation="update",le="5.0"}} {etcd_le_5}
etcd_request_duration_seconds_bucket{{operation="update",le="+Inf"}} {etcd_inf}
kubelet_pleg_relist_duration_seconds_bucket{{le="0.01"}} {900 + n * 3}
kubelet_pleg_relist_duration_seconds_bucket{{le="+Inf"}} {pleg_count}
kubelet_pleg_relist_duration_seconds_count {pleg_count}
kubelet_running_pods 26
go_memstats_alloc_bytes_total {alloc_total}
go_memstats_heap_inuse_bytes 524288000
go_memstats_heap_alloc_bytes 314572800
go_goroutines 5420
go_gc_duration_seconds_count {500 + n * 2}
kubernetes_build_info{{git_version="v1.37.2+k3s1"}} 1
"""
        else:
            # Simulate RustKube: low alloc churn (~20 KiB/s), 0 steady-state PLEG, fast writes (<15ms)
            alloc_total = 10_000_000 + n * 20_480
            pleg_count = 0
            text = f"""# HELP apiserver_request_duration_seconds Latency
# TYPE apiserver_request_duration_seconds histogram
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.005"}} {100 + n * 16}
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.01"}} {115 + n * 19}
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="0.025"}} {120 + n * 20}
apiserver_request_duration_seconds_bucket{{verb="POST",resource="pods",le="+Inf"}} {120 + n * 20}
apiserver_request_duration_seconds_bucket{{verb="GET",resource="pods",le="0.005"}} {300 + n * 30}
apiserver_request_duration_seconds_bucket{{verb="GET",resource="pods",le="+Inf"}} {300 + n * 30}
apiserver_request_total{{verb="POST",code="201"}} {120 + n * 20}
apiserver_request_total{{verb="POST",code="500"}} 0
etcd_request_duration_seconds_bucket{{operation="put",le="0.005"}} {90 + n * 17}
etcd_request_duration_seconds_bucket{{operation="put",le="0.01"}} {115 + n * 19}
etcd_request_duration_seconds_bucket{{operation="put",le="0.025"}} {120 + n * 20}
etcd_request_duration_seconds_bucket{{operation="put",le="+Inf"}} {120 + n * 20}
rk_store_wal_fsync_duration_seconds_bucket{{le="0.005"}} {118 + n * 19}
rk_store_wal_fsync_duration_seconds_bucket{{le="0.01"}} {120 + n * 20}
rk_store_wal_fsync_duration_seconds_bucket{{le="+Inf"}} {120 + n * 20}
kubelet_pleg_relist_duration_seconds_count {pleg_count}
kubelet_running_pods 26
rk_alloc_bytes_total {alloc_total}
rk_alloc_live_bytes 14680064
rk_sched_yield_total 0
rustkube_build_info{{git_version="v0.1.0-rk"}} 1
"""
        encoded = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


class _ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True


def _start_mock_server(mode: str) -> tuple[_ReusableTCPServer, int]:
    srv = _ReusableTCPServer(("127.0.0.1", 0), _MockMetricsHandler)
    srv.mock_state = {"mode": mode, "scrapes": 0, "lock": threading.Lock(), "probe_delay": 0.001}  # type: ignore[attr-defined]
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _write_fake_proc_entry(
    proc_root: pathlib.Path,
    pid: int,
    comm: str,
    argv: list[str],
    *,
    pss_kib: int,
    pss_anon_kib: int,
    pss_file_kib: int,
    rss_kib: int,
    priv_dirty_kib: int,
    cgroup_rel: str,
    utime: int = 100,
    stime: int = 20,
    vol_switches: int = 10,
    nonvol_switches: int = 2,
    nr_yield: int | None = 0,
    omit_smaps: bool = False,
) -> None:
    pdir = proc_root / str(pid)
    (pdir / "fd").mkdir(parents=True, exist_ok=True)
    (pdir / "task" / str(pid)).mkdir(parents=True, exist_ok=True)
    for i in range(6):
        (pdir / "fd" / str(i)).write_text("", encoding="utf-8")

    # /proc/<pid>/stat: 22+ fields after (comm)
    # state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime
    stat_fields = [
        "S", "1", "1", "1", "0", "-1", "4194304",
        "0", "0", "0", "0",
        str(utime), str(stime), "0", "0",
        "20", "0", "2", "0", "12345",
        "0", "0",
    ]
    (pdir / "stat").write_text(f"{pid} ({comm}) " + " ".join(stat_fields) + "\n", encoding="utf-8")
    (pdir / "comm").write_text(comm + "\n", encoding="utf-8")
    (pdir / "cmdline").write_bytes(b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00")
    (pdir / "cgroup").write_text(f"0::{cgroup_rel}\n", encoding="utf-8")

    status_txt = (
        f"Name:\t{comm}\n"
        f"Threads:\t2\n"
        f"VmRSS:\t{rss_kib} kB\n"
        f"RssAnon:\t{pss_anon_kib} kB\n"
        f"RssFile:\t{pss_file_kib} kB\n"
        f"RssShmem:\t0 kB\n"
        f"voluntary_ctxt_switches:\t{vol_switches}\n"
        f"nonvoluntary_ctxt_switches:\t{nonvol_switches}\n"
    )
    (pdir / "status").write_text(status_txt, encoding="utf-8")
    (pdir / "task" / str(pid) / "status").write_text(status_txt, encoding="utf-8")

    sched_lines = [
        f"{comm} ({pid}, #threads: 2)",
        "nr_voluntary_switches : 10",
    ]
    if nr_yield is not None:
        sched_lines.append(f"se.statistics.nr_yield : {nr_yield}")
    (pdir / "task" / str(pid) / "sched").write_text("\n".join(sched_lines) + "\n", encoding="utf-8")

    if not omit_smaps:
        smaps = (
            "00400000-7fff00000000 ---p 00000000 00:00 0 [rollup]\n"
            f"Rss:            {rss_kib} kB\n"
            f"Pss:            {pss_kib} kB\n"
            f"Pss_Anon:       {pss_anon_kib} kB\n"
            f"Pss_File:       {pss_file_kib} kB\n"
            f"Pss_Shmem:      0 kB\n"
            f"Shared_Clean:   {max(0, rss_kib - pss_kib)} kB\n"
            f"Shared_Dirty:   0 kB\n"
            f"Private_Clean:  {max(0, pss_file_kib)} kB\n"
            f"Private_Dirty:  {priv_dirty_kib} kB\n"
            "SwapPss:        0 kB\n"
        )
        (pdir / "smaps_rollup").write_text(smaps, encoding="utf-8")


def _write_fake_cgroup(
    cg_root: pathlib.Path,
    rel_path: str,
    *,
    current: int,
    anon: int,
    file_b: int,
    shmem: int,
    slab_unreclaimable: int,
    sock: int,
    pagetables: int,
    inactive_file: int = 0,
) -> None:
    (cg_root / "cgroup.controllers").write_text("cpu memory io pids\n", encoding="utf-8")
    cdir = cg_root / rel_path.lstrip("/")
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "memory.current").write_text(f"{current}\n", encoding="utf-8")
    (cdir / "memory.stat").write_text(
        f"anon {anon}\n"
        f"file {file_b}\n"
        f"shmem {shmem}\n"
        f"slab_unreclaimable {slab_unreclaimable}\n"
        f"slab_reclaimable 65536\n"
        f"sock {sock}\n"
        f"pagetables {pagetables}\n"
        f"kernel {slab_unreclaimable + pagetables + sock}\n"
        f"kernel_stack 131072\n"
        f"inactive_file {inactive_file}\n"
        f"active_file {max(0, file_b - inactive_file)}\n",
        encoding="utf-8",
    )


class TestBaselineHarnessCore(unittest.TestCase):
    def test_parse_duration(self) -> None:
        self.assertEqual(measure.parse_duration("0"), 0.0)
        self.assertEqual(measure.parse_duration("500ms"), 0.5)
        self.assertEqual(measure.parse_duration("60s"), 60.0)
        self.assertEqual(measure.parse_duration("5m"), 300.0)
        self.assertEqual(measure.parse_duration("24h"), 86400.0)
        self.assertEqual(measure.parse_duration("1d"), 86400.0)
        self.assertEqual(measure.parse_duration("1h30m"), 5400.0)
        with self.assertRaises(ValueError):
            measure.parse_duration("24x")

    def test_streaming_stats_exact_and_compacted_o1(self) -> None:
        # Exact path (<= 4096)
        st = measure.StreamingStats(max_exact=100)
        for i in range(1, 101):
            st.add(float(i))
        d = st.to_dict()
        self.assertTrue(d["exact"])
        self.assertEqual(d["count"], 100)
        self.assertEqual(d["min"], 1.0)
        self.assertEqual(d["max"], 100.0)
        self.assertAlmostEqual(d["p50"], 50.5, places=2)
        self.assertAlmostEqual(d["p95"], 95.05, places=2)

        # Compacted O(1) sketch path (> max_exact, simulating 24h @ high frequency)
        big = measure.StreamingStats(max_exact=100)
        for i in range(1, 20001):
            big.add(float(i))
        bd = big.to_dict()
        self.assertFalse(bd["exact"])
        self.assertIsNone(big._exact)
        self.assertEqual(bd["count"], 20000)
        self.assertEqual(bd["min"], 1.0)
        self.assertEqual(bd["max"], 20000.0)
        self.assertAlmostEqual(bd["mean"], 10000.5, places=1)
        # Quantile error should be well within 1%
        self.assertLess(abs(bd["p50"] - 10000.0) / 10000.0, 0.01)
        self.assertLess(abs(bd["p95"] - 19000.0) / 19000.0, 0.01)
        self.assertLess(abs(bd["p99"] - 19800.0) / 19800.0, 0.01)

    def test_prometheus_parser_and_histogram_quantile(self) -> None:
        prom = """
# HELP apiserver_request_duration_seconds Request latency
# TYPE apiserver_request_duration_seconds histogram
apiserver_request_duration_seconds_bucket{verb="POST",resource="pods",le="0.01"} 50
apiserver_request_duration_seconds_bucket{verb="POST",resource="pods",le="0.05"} 90
apiserver_request_duration_seconds_bucket{verb="POST",resource="pods",le="0.1"} 100
apiserver_request_duration_seconds_bucket{verb="POST",resource="pods",le="+Inf"} 100
apiserver_request_duration_seconds_bucket{verb="WATCH",resource="pods",le="60"} 10
apiserver_request_duration_seconds_bucket{verb="WATCH",resource="pods",le="+Inf"} 50
some_metric{note="escaped \\"quote\\""} 1.5e+02 1700000000
nan_metric NaN
"""
        parsed = measure.parse_prometheus_text(prom)
        self.assertIn("some_metric", parsed)
        self.assertEqual(parsed["some_metric"][0].labels["note"], 'escaped "quote"')
        self.assertEqual(parsed["some_metric"][0].value, 150.0)
        self.assertNotIn("nan_metric", parsed)

        raw = measure.extract_raw_metrics(parsed)
        # WATCH must be excluded from api_all_buckets
        self.assertEqual(raw["api_all_buckets"][math.inf], 100.0)
        # p50 is at rank 50 -> exact boundary 0.01s = 10ms
        self.assertAlmostEqual(
            measure.histogram_quantile_seconds(raw["api_all_buckets"], 0.50) * 1000.0,
            10.0,
            places=2,
        )
        # p95 is halfway between 90 (0.05s) and 100 (0.10s) -> 0.075s = 75ms
        self.assertAlmostEqual(
            measure.histogram_quantile_seconds(raw["api_all_buckets"], 0.95) * 1000.0,
            75.0,
            places=2,
        )

        # Counter reset safety
        prev = {0.01: 80.0, math.inf: 100.0}
        curr = {0.01: 15.0, math.inf: 20.0}
        delta = measure.diff_histogram_buckets(prev, curr)
        self.assertEqual(delta[0.01], 15.0)
        self.assertEqual(delta[math.inf], 20.0)

    def test_parse_proc_stat_with_spaces_and_parens(self) -> None:
        line = "4242 (k3s (worker) 1) S 1 1 1 0 -1 0 0 0 0 0 150 50 0 0 20 0 8 0 99999 0 0\n"
        st = measure.parse_proc_stat(line)
        self.assertIsNotNone(st)
        assert st is not None
        self.assertEqual(st["comm"], "k3s (worker) 1")
        self.assertEqual(st["utime_ticks"], 150)
        self.assertEqual(st["stime_ticks"], 50)
        self.assertEqual(st["threads"], 8)
        self.assertEqual(st["starttime_ticks"], 99999)

    def test_proc_and_cgroup_discovery_k3s_vs_rustkube_and_hierarchy_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            proc_k3s = root / "proc_k3s"
            cg_k3s = root / "cg_k3s"
            proc_k3s.mkdir()
            cg_k3s.mkdir()

            _write_fake_proc_entry(
                proc_k3s, 100, "k3s-server", ["/usr/local/bin/k3s", "server"],
                pss_kib=700_000, pss_anon_kib=650_000, pss_file_kib=50_000,
                rss_kib=720_000, priv_dirty_kib=640_000, cgroup_rel="/system.slice/k3s.service",
                nr_yield=12,
            )
            _write_fake_proc_entry(
                proc_k3s, 101, "containerd", ["containerd"],
                pss_kib=130_000, pss_anon_kib=110_000, pss_file_kib=20_000,
                rss_kib=135_000, priv_dirty_kib=105_000, cgroup_rel="/system.slice/k3s.service/child",
                nr_yield=3,
            )
            # 2 shims (one without smaps_rollup to test fallback)
            _write_fake_proc_entry(
                proc_k3s, 201, "containerd-shim", ["containerd-shim-runc-v2", "-id", "pod1"],
                pss_kib=18_000, pss_anon_kib=16_000, pss_file_kib=2_000,
                rss_kib=20_000, priv_dirty_kib=15_000, cgroup_rel="/kubepods.slice/pod1",
            )
            _write_fake_proc_entry(
                proc_k3s, 202, "containerd-shim", ["containerd-shim-runc-v2", "-id", "pod2"],
                pss_kib=18_000, pss_anon_kib=16_000, pss_file_kib=2_000,
                rss_kib=20_000, priv_dirty_kib=15_000, cgroup_rel="/kubepods.slice/pod2",
                omit_smaps=True,
            )

            # Parent + child cgroups: child must NOT be double counted in aggregate
            _write_fake_cgroup(
                cg_k3s, "/system.slice/k3s.service",
                current=900 * measure.MIB, anon=800 * measure.MIB, file_b=80 * measure.MIB,
                shmem=4 * measure.MIB, slab_unreclaimable=10 * measure.MIB,
                sock=2 * measure.MIB, pagetables=4 * measure.MIB, inactive_file=20 * measure.MIB,
            )
            _write_fake_cgroup(
                cg_k3s, "/system.slice/k3s.service/child",
                current=130 * measure.MIB, anon=110 * measure.MIB, file_b=20 * measure.MIB,
                shmem=0, slab_unreclaimable=1 * measure.MIB, sock=0, pagetables=1 * measure.MIB,
            )
            _write_fake_cgroup(
                cg_k3s, "/kubepods.slice/pod1",
                current=20 * measure.MIB, anon=18 * measure.MIB, file_b=2 * measure.MIB,
                shmem=0, slab_unreclaimable=512 * measure.KIB, sock=0, pagetables=256 * measure.KIB,
            )

            detected, procs = measure.discover_processes("auto", str(proc_k3s))
            self.assertEqual(detected, "k3s")
            self.assertEqual(len(procs), 4)
            fallback_proc = [p for p in procs if p["pid"] == 202][0]
            self.assertEqual(fallback_proc["memory_source"], "status_fallback")

            cg_sum, cg_entries = measure.read_cgroup_v2_metrics(
                [p["cgroup_v2_path"] for p in procs if p["cgroup_v2_path"]],
                cgroup_root=str(cg_k3s),
            )
            self.assertTrue(cg_sum["available"])
            # Only /system.slice/k3s.service and /kubepods.slice/pod1 aggregated (child excluded, pod2 unreadable)
            self.assertEqual(cg_sum["cgroup_count"], 2)
            self.assertEqual(cg_sum["anon_bytes"], (800 + 18) * measure.MIB)
            child_entry = [e for e in cg_entries if e["path"] == "/system.slice/k3s.service/child"][0]
            self.assertFalse(child_entry["included_in_aggregate"])

            # RustKube auto-detect + zero-shim accounting
            proc_rk = root / "proc_rk"
            proc_rk.mkdir()
            _write_fake_proc_entry(
                proc_rk, 300, "rustkube", ["/usr/bin/rustkube", "server"],
                pss_kib=24_000, pss_anon_kib=17_000, pss_file_kib=7_000,
                rss_kib=25_000, priv_dirty_kib=16_500, cgroup_rel="/system.slice/rustkube.service",
            )
            _write_fake_proc_entry(
                proc_rk, 301, "rustkube-anchor", ["/usr/bin/rustkube-anchor"],
                pss_kib=300, pss_anon_kib=150, pss_file_kib=150,
                rss_kib=400, priv_dirty_kib=150, cgroup_rel="/system.slice/rustkube.service",
            )
            _write_fake_proc_entry(
                proc_rk, 302, "rustkube-rt", ["/usr/bin/rustkube-rt"],
                pss_kib=1_700, pss_anon_kib=1_000, pss_file_kib=700,
                rss_kib=1_900, priv_dirty_kib=950, cgroup_rel="/system.slice/rustkube.service",
            )
            detected_rk, procs_rk = measure.discover_processes("auto", str(proc_rk))
            self.assertEqual(detected_rk, "rustkube")
            self.assertEqual(len(procs_rk), 3)
            mem_rk = measure.summarize_process_memory(procs_rk)
            shim_rk = measure.compute_shim_accounting("rustkube", mem_rk, 26, None, None)
            self.assertEqual(shim_rk["model"], "zero_shim")
            self.assertEqual(shim_rk["shim_process_count"], 0)
            self.assertEqual(shim_rk["per_pod_shim_pss_bytes"], 0.0)
            self.assertEqual(shim_rk["runtime_daemon_pss_bytes"], 2_000 * measure.KIB)


class TestEndToEndHarnessAndDiff(unittest.TestCase):
    def test_end_to_end_k3s_vs_rustkube_diff_and_merge(self) -> None:
        k3s_srv, k3s_port = _start_mock_server("k3s")
        rk_srv, rk_port = _start_mock_server("rustkube")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                proc_k3s, cg_k3s = root / "proc_k3s", root / "cg_k3s"
                proc_rk, cg_rk = root / "proc_rk", root / "cg_rk"
                for d in (proc_k3s, cg_k3s, proc_rk, cg_rk):
                    d.mkdir()
                (proc_k3s / "meminfo").write_text("MemTotal:       32768000 kB\n", encoding="utf-8")
                (proc_rk / "meminfo").write_text("MemTotal:       32768000 kB\n", encoding="utf-8")

                # Populate K3s processes (~1.3 GiB single node)
                _write_fake_proc_entry(
                    proc_k3s, 100, "k3s-server", ["/usr/local/bin/k3s", "server"],
                    pss_kib=750_000, pss_anon_kib=700_000, pss_file_kib=50_000,
                    rss_kib=760_000, priv_dirty_kib=690_000, cgroup_rel="/system.slice/k3s.service",
                    utime=500, stime=100, vol_switches=1000, nr_yield=15,
                )
                _write_fake_proc_entry(
                    proc_k3s, 101, "containerd", ["containerd"],
                    pss_kib=132_000, pss_anon_kib=112_000, pss_file_kib=20_000,
                    rss_kib=135_000, priv_dirty_kib=110_000, cgroup_rel="/system.slice/containerd.service",
                    nr_yield=2,
                )
                for idx in range(26):
                    _write_fake_proc_entry(
                        proc_k3s, 200 + idx, "containerd-shim",
                        ["containerd-shim-runc-v2", "-id", f"pod-{idx}"],
                        pss_kib=18_432, pss_anon_kib=16_384, pss_file_kib=2_048,
                        rss_kib=19_000, priv_dirty_kib=16_000, cgroup_rel=f"/kubepods.slice/pod-{idx}",
                        nr_yield=0,
                    )
                _write_fake_cgroup(
                    cg_k3s, "/system.slice/k3s.service",
                    current=800 * measure.MIB, anon=710 * measure.MIB, file_b=70 * measure.MIB,
                    shmem=4 * measure.MIB, slab_unreclaimable=12 * measure.MIB,
                    sock=2 * measure.MIB, pagetables=4 * measure.MIB,
                )

                # Populate RustKube processes (~27.5 MiB single node, passes ADR-019 <= 32 MiB!)
                _write_fake_proc_entry(
                    proc_rk, 300, "rustkube", ["/usr/bin/rustkube", "server"],
                    pss_kib=24_576, pss_anon_kib=17_408, pss_file_kib=7_168,
                    rss_kib=25_600, priv_dirty_kib=17_000, cgroup_rel="/system.slice/rustkube.service",
                    utime=10, stime=5, vol_switches=5, nr_yield=0,
                )
                _write_fake_proc_entry(
                    proc_rk, 301, "rustkube-anchor", ["/usr/bin/rustkube-anchor"],
                    pss_kib=300, pss_anon_kib=150, pss_file_kib=150,
                    rss_kib=350, priv_dirty_kib=150, cgroup_rel="/system.slice/rustkube.service",
                    utime=1, stime=1, vol_switches=1, nr_yield=0,
                )
                _write_fake_proc_entry(
                    proc_rk, 302, "rustkube-rt", ["/usr/bin/rustkube-rt"],
                    pss_kib=1_748, pss_anon_kib=1_024, pss_file_kib=724,
                    rss_kib=1_900, priv_dirty_kib=1_000, cgroup_rel="/system.slice/rustkube.service",
                    utime=2, stime=1, vol_switches=2, nr_yield=0,
                )
                _write_fake_proc_entry(
                    proc_rk, 303, "rk-dns", ["/usr/bin/rk-dns"],
                    pss_kib=1_536, pss_anon_kib=1_024, pss_file_kib=512,
                    rss_kib=1_600, priv_dirty_kib=1_000, cgroup_rel="/system.slice/rustkube.service",
                    utime=1, stime=0, vol_switches=1, nr_yield=0,
                )
                _write_fake_cgroup(
                    cg_rk, "/system.slice/rustkube.service",
                    current=30 * measure.MIB, anon=20 * measure.MIB, file_b=8 * measure.MIB,
                    shmem=512 * measure.KIB, slab_unreclaimable=1 * measure.MIB,
                    sock=64 * measure.KIB, pagetables=128 * measure.KIB,
                )

                k3s_out = root / "k3s.json"
                rk_out = root / "rustkube.json"
                diff_json_out = root / "diff.json"
                diff_md_out = root / "diff.md"

                # Capture K3s
                rc = measure.main([
                    "--target", "k3s",
                    "--proc-root", str(proc_k3s),
                    "--cgroup-root", str(cg_k3s),
                    "--metrics-url", f"http://127.0.0.1:{k3s_port}/metrics",
                    "--probe-url", f"http://127.0.0.1:{k3s_port}/healthz",
                    "--probe-count", "3",
                    "--rate-window", "0.2s",
                    "--no-kubectl",
                    "--bpftool-bin", "nonexistent-bpftool-bin",
                    "-o", str(k3s_out),
                ])
                self.assertEqual(rc, 0)

                # Capture RustKube with auto-detect + --fail-on-budget (must pass!)
                rc = measure.main([
                    "--target", "auto",
                    "--node-role", "leader",
                    "--proc-root", str(proc_rk),
                    "--cgroup-root", str(cg_rk),
                    "--metrics-url", f"http://127.0.0.1:{rk_port}/metrics",
                    "--probe-url", f"http://127.0.0.1:{rk_port}/healthz",
                    "--probe-count", "3",
                    "--rate-window", "0.2s",
                    "--no-kubectl",
                    "--bpftool-bin", "nonexistent-bpftool-bin",
                    "--fail-on-budget",
                    "-o", str(rk_out),
                ])
                self.assertEqual(rc, 0)

                k3s_rep = json.loads(k3s_out.read_text(encoding="utf-8"))
                rk_rep = json.loads(rk_out.read_text(encoding="utf-8"))

                self.assertEqual(k3s_rep["schema_version"], 1)
                self.assertEqual(k3s_rep["target"]["detected"], "k3s")
                self.assertEqual(k3s_rep["target"]["version"], "v1.37.2+k3s1")
                self.assertEqual(k3s_rep["summary"]["shim_accounting"]["shim_process_count"], 26)
                self.assertFalse(k3s_rep["summary"]["ebpf_networking"]["available"])
                self.assertIsNone(k3s_rep["summary"]["ebpf_networking"]["total_memlock_bytes"])
                self.assertIn("not found", k3s_rep["summary"]["ebpf_networking"]["reason"])
                self.assertFalse(k3s_rep["budget_checks"]["passed"])
                self.assertGreater(k3s_rep["summary"]["alloc_churn"]["alloc_bytes_per_sec"], 1_000_000)
                self.assertGreater(k3s_rep["summary"]["pleg"]["relist_rate_per_sec"], 0.0)
                self.assertTrue(k3s_rep["summary"]["latency"]["synthetic_probe"]["available"])

                self.assertEqual(rk_rep["schema_version"], 1)
                self.assertEqual(rk_rep["target"]["detected"], "rustkube")
                self.assertEqual(rk_rep["target"]["version"], "v0.1.0-rk")
                self.assertEqual(rk_rep["summary"]["shim_accounting"]["model"], "zero_shim")
                self.assertEqual(rk_rep["summary"]["shim_accounting"]["per_pod_shim_pss_bytes"], 0.0)
                self.assertEqual(rk_rep["summary"]["pleg"]["relist_rate_per_sec"], 0.0)
                self.assertTrue(rk_rep["budget_checks"]["passed"])

                # Run --diff (JSON + Markdown)
                rc = measure.main([
                    "--diff", str(k3s_out), str(rk_out),
                    "--diff-format", "json",
                    "--fail-on-budget",
                    "-o", str(diff_json_out),
                ])
                self.assertEqual(rc, 0)
                rc = measure.main([
                    "--diff", str(k3s_out), str(rk_out),
                    "--diff-format", "markdown",
                    "-o", str(diff_md_out),
                ])
                self.assertEqual(rc, 0)

                diff_doc = json.loads(diff_json_out.read_text(encoding="utf-8"))
                self.assertEqual(diff_doc["schema_version"], 1)
                self.assertFalse(diff_doc["budget_gates"]["base_passed"])
                self.assertTrue(diff_doc["budget_gates"]["candidate_passed"])
                pss_row = [r for r in diff_doc["metrics"] if r["id"] == "total_plumbing_pss_mib"][0]
                self.assertEqual(pss_row["direction"], "improved")
                self.assertLess(pss_row["delta_pct"], -95.0)

                md_text = diff_md_out.read_text(encoding="utf-8")
                self.assertIn("ADR-019 / ADR-024 Budget Gates", md_text)
                self.assertIn("FAIL -> PASS", md_text)

                # Test --merge (3-node HA RustKube cluster)
                merged_out = root / "cluster_rk.json"
                rc = measure.main([
                    "--merge", str(rk_out), str(rk_out), str(rk_out),
                    "--fail-on-budget",
                    "-o", str(merged_out),
                ])
                self.assertEqual(rc, 0)
                merged_doc = json.loads(merged_out.read_text(encoding="utf-8"))
                self.assertEqual(merged_doc["target"]["node_count"], 3)
                self.assertEqual(merged_doc["budget_checks"]["profile"], "adr019_adr024_3node_ha")
                self.assertTrue(merged_doc["budget_checks"]["passed"])
        finally:
            k3s_srv.shutdown()
            k3s_srv.server_close()
            rk_srv.shutdown()
            rk_srv.server_close()

    def test_continuous_capture_jsonl_and_sigterm_checkpoint(self) -> None:
        rk_srv, rk_port = _start_mock_server("rustkube")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                proc_rk = root / "proc_rk"
                cg_rk = root / "cg_rk"
                proc_rk.mkdir()
                cg_rk.mkdir()
                _write_fake_proc_entry(
                    proc_rk, 400, "rustkube", ["/usr/bin/rustkube", "server"],
                    pss_kib=20_000, pss_anon_kib=14_000, pss_file_kib=6_000,
                    rss_kib=21_000, priv_dirty_kib=13_500, cgroup_rel="/system.slice/rustkube.service",
                )
                _write_fake_cgroup(
                    cg_rk, "/system.slice/rustkube.service",
                    current=22 * measure.MIB, anon=15 * measure.MIB, file_b=6 * measure.MIB,
                    shmem=0, slab_unreclaimable=512 * measure.KIB, sock=0, pagetables=128 * measure.KIB,
                )

                # 1) Fast-forwarded multi-sample continuous run
                out_json = root / "cont.json"
                out_jsonl = root / "cont.samples.jsonl"
                rc = measure.main([
                    "--target", "rustkube",
                    "--proc-root", str(proc_rk),
                    "--cgroup-root", str(cg_rk),
                    "--metrics-url", f"http://127.0.0.1:{rk_port}/metrics",
                    "--duration", "0.9s",
                    "--interval", "0.25s",
                    "--checkpoint-every", "2",
                    "--no-kubectl",
                    "--bpftool-bin", "nonexistent-bpftool",
                    "-o", str(out_json),
                    "--samples-out", str(out_jsonl),
                ])
                self.assertEqual(rc, 0)
                rep = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(rep["mode"], "continuous")
                self.assertFalse(rep["capture"]["interrupted"])
                self.assertGreaterEqual(rep["capture"]["sample_count"], 3)
                lines = [ln for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(lines), rep["capture"]["sample_count"])
                self.assertEqual(
                    rep["timeseries_stats"]["total_plumbing_pss_bytes"]["count"],
                    rep["capture"]["sample_count"],
                )

                # 2) Graceful SIGTERM checkpointing during a long 24h capture
                sig_json = root / "sigterm.json"
                sig_jsonl = root / "sigterm.samples.jsonl"
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        str(HARNESS_DIR / "measure.py"),
                        "--target", "rustkube",
                        "--proc-root", str(proc_rk),
                        "--cgroup-root", str(cg_rk),
                        "--metrics-url", f"http://127.0.0.1:{rk_port}/metrics",
                        "--duration", "24h",
                        "--interval", "0.2s",
                        "--checkpoint-every", "1",
                        "--no-kubectl",
                        "--bpftool-bin", "nonexistent-bpftool",
                        "-o", str(sig_json),
                        "--samples-out", str(sig_jsonl),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                # Wait until at least 2 samples are checkpointed, then send SIGTERM
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if sig_jsonl.exists() and len(sig_jsonl.read_text(encoding="utf-8").splitlines()) >= 2:
                        break
                    time.sleep(0.05)
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=5.0)
                self.assertEqual(proc.returncode, 0, msg=f"stderr={stderr}")
                self.assertTrue(sig_json.exists())
                sig_rep = json.loads(sig_json.read_text(encoding="utf-8"))
                self.assertTrue(sig_rep["capture"]["interrupted"])
                self.assertGreaterEqual(sig_rep["capture"]["sample_count"], 2)
                self.assertEqual(sig_rep["capture"]["duration_requested_sec"], 86400.0)
        finally:
            rk_srv.shutdown()
            rk_srv.server_close()

    def test_bpftool_json_parsing_with_stub_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stub = pathlib.Path(tmp) / "fake-bpftool"
            stub.write_text(
                "#!/bin/sh\n"
                'echo \'[{"id":1,"type":"sk_storage","name":"rk_revnat","bytes_key":4,"bytes_value":32,"max_entries":0,"bytes_memlock":4096},'
                '{"id":2,"type":"hash","name":"rk_svc_map","bytes_key":8,"bytes_value":16,"max_entries":4096,"bytes_memlock":262144}]\'\n',
                encoding="utf-8",
            )
            os.chmod(stub, 0o755)
            res = measure.probe_bpftool(str(stub))
            self.assertTrue(res["available"])
            self.assertEqual(res["map_count"], 2)
            self.assertEqual(res["total_memlock_bytes"], 266240)

    def test_graceful_missing_everything(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_proc = pathlib.Path(tmp) / "empty_proc"
            empty_proc.mkdir()
            out_json = pathlib.Path(tmp) / "empty.json"
            rc = measure.main([
                "--target", "auto",
                "--proc-root", str(empty_proc),
                "--cgroup-root", str(pathlib.Path(tmp) / "no_cgroup"),
                "--metrics-url", "http://127.0.0.1:1/metrics",
                "--probe-timeout", "0.5",
                "--rate-window", "0",
                "--no-kubectl",
                "--bpftool-bin", "nonexistent-bpftool",
                "-o", str(out_json),
            ])
            self.assertEqual(rc, 0)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rep["schema_version"], 1)
            self.assertFalse(rep["summary"]["memory_cgroup_v2"]["available"])
            self.assertFalse(rep["summary"]["ebpf_networking"]["available"])
            self.assertFalse(rep["summary"]["latency"]["api"]["available"])
            self.assertGreater(len(rep["warnings"]), 0)


if __name__ == "__main__":
    unittest.main()
