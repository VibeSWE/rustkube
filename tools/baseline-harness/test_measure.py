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
import unittest.mock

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
rustkube_memory_bytes{{subsystem="store"}} 6291456
rustkube_memory_bytes{{subsystem="apiserver_cache"}} 4194304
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
    nr_wakeups: int | None = 0,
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
    if nr_wakeups is not None:
        sched_lines.append(f"se.statistics.nr_wakeups : {nr_wakeups}")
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


class TestMulticallClassification(unittest.TestCase):
    """The single `rustkube` executable: roles come from comm when argv[0] is the shared binary."""

    def test_multicall_runtime_is_a_runtime_daemon(self) -> None:
        exe = "/opt/rk/bin/rustkube"
        self.assertEqual(
            measure.classify_process("rustkube-rt", [exe, "__rt", "--anchor", "a"], "rustkube"),
            ("rustkube", "runtime_daemon"),
        )
        self.assertEqual(
            measure.classify_process("rustkube-anchor", ["rustkube-anchor", "--socket", "a"], "rustkube"),
            ("rustkube", "runtime_daemon"),
        )
        self.assertEqual(
            measure.classify_process("rustkube", [exe, "server"], "rustkube"),
            ("rustkube", "control_plane"),
        )
        # Separate binaries keep their roles.
        self.assertEqual(
            measure.classify_process("rustkube-rt", ["/opt/rk/bin/rustkube-rt", "--anchor", "a"], "rustkube"),
            ("rustkube", "runtime_daemon"),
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

                # Fake bpftool stub (< 2 MiB) so RustKube passes all hard gates without --allow-skips
                fake_bpftool = root / "fake-bpftool"
                fake_bpftool.write_text(
                    "#!/bin/sh\n"
                    'echo \'[{"id":1,"type":"sk_storage","name":"rk_revnat","bytes_key":4,"bytes_value":32,"max_entries":0,"bytes_memlock":65536}]\'\n',
                    encoding="utf-8",
                )
                os.chmod(fake_bpftool, 0o755)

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

                # Capture RustKube with auto-detect + --fail-on-budget (all hard gates measured & pass!)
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
                    "--bpftool-bin", str(fake_bpftool),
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
                self.assertEqual(rk_rep["summary"]["memory_process"]["rustkube_memory_bytes"], 10485760)
                self.assertEqual(rk_rep["budget_checks"]["skipped_hard_gates"], 0)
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

                # Test --merge (3 distinct HA RustKube nodes)
                node_paths = []
                for idx in range(1, 4):
                    ndoc = json.loads(rk_out.read_text(encoding="utf-8"))
                    ndoc["host"]["hostname"] = f"rk-node-{idx}"
                    np = root / f"rk-node-{idx}.json"
                    np.write_text(json.dumps(ndoc), encoding="utf-8")
                    node_paths.append(str(np))

                merged_out = root / "cluster_rk.json"
                rc = measure.main([
                    "--merge", *node_paths,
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
            # Empty capture must NEVER pass budget checks
            self.assertFalse(rep["budget_checks"]["passed"])
            self.assertFalse(rep["budget_checks"]["capture_valid"])


class TestReviewRegressionFixes(unittest.TestCase):
    """Regression suite covering Astra 6.2 + DeepSeek 1017 review findings."""

    def _make_valid_rk_report(
        self,
        hostname: str = "rk-node-1",
        ebpf_bytes: int = 512 * measure.KIB,
        node_count: int = 1,
    ) -> dict:
        return {
            "schema_version": 1,
            "harness_version": measure.HARNESS_VERSION,
            "captured_at_utc": "2026-12-03T12:00:00Z",
            "mode": "single_shot",
            "target": {
                "requested": "rustkube",
                "detected": "rustkube",
                "version": "v0.1.0-rk",
                "version_source": "metrics",
                "node_role": "single",
                "node_count": node_count,
            },
            "host": {
                "hostname": hostname,
                "kernel": "6.12.0",
                "arch": "x86_64",
                "cpu_count": 4,
                "mem_total_bytes": 16 * 1024 * measure.MIB,
                "cgroup_version": "v2",
            },
            "capture": {
                "started_at_utc": "2026-12-03T12:00:00Z",
                "ended_at_utc": "2026-12-03T12:00:02Z",
                "duration_requested_sec": 0.0,
                "duration_actual_sec": 2.0,
                "interval_sec": 2.0,
                "sample_count": 1,
                "interrupted": False,
                "samples_jsonl_path": None,
            },
            "summary": {
                "memory_process": {
                    "process_count": 2,
                    "core_process_count": 2,
                    "smaps_rollup_processes": 2,
                    "pss_approximate": False,
                    "pss_approximate_processes": 0,
                    "pss_missing_processes": 0,
                    "total_plumbing_pss_bytes": 24 * measure.MIB,
                    "total_plumbing_rss_bytes": 26 * measure.MIB,
                    "total_plumbing_pss_anon_bytes": 18 * measure.MIB,
                    "total_plumbing_pss_file_bytes": 6 * measure.MIB,
                    "total_plumbing_private_dirty_bytes": 17 * measure.MIB,
                    "total_plumbing_excl_dns_pss_bytes": 24 * measure.MIB,
                    "total_plumbing_excl_dns_rss_bytes": 26 * measure.MIB,
                    "rk_dns_pss_bytes": 0,
                    "external_dns_pss_bytes": 0,
                    "total_plumbing_with_rk_dns_pss_bytes": 24 * measure.MIB,
                    "rustkube_memory_bytes": 10 * measure.MIB,
                    "rustkube_memory_by_subsystem": {"store": 10 * measure.MIB},
                    "by_role": {
                        "control_plane": {
                            "count": 1,
                            "pss_bytes": 22 * measure.MIB,
                            "pss_anon_bytes": 17 * measure.MIB,
                            "pss_file_bytes": 5 * measure.MIB,
                            "rss_bytes": 24 * measure.MIB,
                            "private_dirty_bytes": 16 * measure.MIB,
                        },
                        "runtime_daemon": {
                            "count": 1,
                            "pss_bytes": 2 * measure.MIB,
                            "pss_anon_bytes": 1 * measure.MIB,
                            "pss_file_bytes": 1 * measure.MIB,
                            "rss_bytes": 2 * measure.MIB,
                            "private_dirty_bytes": 1 * measure.MIB,
                        },
                        "pod_shim": {"count": 0, "pss_bytes": 0, "pss_anon_bytes": 0, "pss_file_bytes": 0, "rss_bytes": 0, "private_dirty_bytes": 0},
                        "dns": {"count": 0, "pss_bytes": 0, "pss_anon_bytes": 0, "pss_file_bytes": 0, "rss_bytes": 0, "private_dirty_bytes": 0},
                        "aux_system": {"count": 0, "pss_bytes": 0, "pss_anon_bytes": 0, "pss_file_bytes": 0, "rss_bytes": 0, "private_dirty_bytes": 0},
                        "other": {"count": 0, "pss_bytes": 0, "pss_anon_bytes": 0, "pss_file_bytes": 0, "rss_bytes": 0, "private_dirty_bytes": 0},
                    },
                },
                "memory_cgroup_v2": {
                    "available": True,
                    "reason": None,
                    "cgroup_count": 1,
                    "memory_current_bytes": 26 * measure.MIB,
                    "working_set_bytes": 24 * measure.MIB,
                    "anon_bytes": 18 * measure.MIB,
                    "file_bytes": 6 * measure.MIB,
                    "shmem_bytes": 0,
                    "slab_unreclaimable_bytes": 1 * measure.MIB,
                    "slab_reclaimable_bytes": 64 * measure.KIB,
                    "sock_bytes": 64 * measure.KIB,
                    "pagetables_bytes": 128 * measure.KIB,
                    "kernel_bytes": 1200 * measure.KIB,
                    "kernel_stack_bytes": 128 * measure.KIB,
                },
                "shim_accounting": {
                    "model": "zero_shim",
                    "pod_count": 26,
                    "pod_count_source": "metrics_kubelet_running_pods",
                    "shim_process_count": 0,
                    "shim_total_pss_bytes": 0,
                    "shim_total_rss_bytes": 0,
                    "shim_total_private_dirty_bytes": 0,
                    "per_pod_shim_pss_bytes": 0.0,
                    "per_pod_shim_rss_bytes": 0.0,
                    "runtime_daemon_process_count": 1,
                    "runtime_daemon_pss_bytes": 2 * measure.MIB,
                    "runtime_daemon_rss_bytes": 2 * measure.MIB,
                    "per_pod_runtime_amortized_pss_bytes": round((2 * measure.MIB) / 26, 2),
                },
                "latency": {
                    "api": {
                        "available": True,
                        "reason": None,
                        "window": "delta",
                        "all": {"p50_ms": 4.0, "p95_ms": 12.0, "p99_ms": 20.0, "count": 50, "rate_per_sec": 25.0},
                        "writes": {"p50_ms": 5.0, "p95_ms": 14.0, "p99_ms": 22.0, "count": 20, "rate_per_sec": 10.0},
                        "reads": {"p50_ms": 3.0, "p95_ms": 8.0, "p99_ms": 12.0, "count": 30, "rate_per_sec": 15.0},
                        "error_5xx_count": 0,
                        "error_5xx_rate_per_sec": 0.0,
                    },
                    "etcd": {
                        "available": True,
                        "reason": None,
                        "window": "delta",
                        "metric_name": "etcd_request_duration_seconds",
                        "p50_ms": 3.0,
                        "p95_ms": 10.0,
                        "p99_ms": 15.0,
                        "count": 20,
                        "rate_per_sec": 10.0,
                        "wal_fsync": None,
                    },
                    "synthetic_probe": {
                        "available": False,
                        "reason": "no --probe-url configured",
                        "url": None,
                        "p50_ms": None,
                        "p95_ms": None,
                        "p99_ms": None,
                        "samples": 0,
                        "errors": 0,
                    },
                },
                "alloc_churn": {
                    "available": True,
                    "reason": None,
                    "source": "rustkube_metrics:rk_alloc_bytes_total",
                    "alloc_bytes_per_sec": 10240.0,
                    "alloc_bytes_total": 100000,
                    "heap_inuse_bytes": 14 * measure.MIB,
                    "heap_alloc_bytes": None,
                    "goroutines": None,
                    "gc_cycles_per_sec": 0.0,
                    "rss_delta_bytes_per_sec": 0.0,
                    "pss_delta_bytes_per_sec": 0.0,
                    "rustkube_memory_bytes": 10 * measure.MIB,
                    "rustkube_memory_by_subsystem": {"store": 10 * measure.MIB},
                },
                "pleg": {
                    "available": True,
                    "reason": None,
                    "source": "kubelet_pleg_relist",
                    "source_kind": "relist",
                    "metric_name": "kubelet_pleg_relist_duration_seconds_count",
                    "relist_total": 0,
                    "relist_rate_per_sec": 0.0,
                    "relist_p50_ms": None,
                    "relist_p95_ms": None,
                    "relist_p99_ms": None,
                    "cri_inventory_rpc_rate_per_sec": None,
                },
                "ebpf_networking": {
                    "available": True,
                    "reason": None,
                    "map_count": 1,
                    "total_memlock_bytes": ebpf_bytes,
                    "estimated_bytes": ebpf_bytes,
                    "maps": [],
                },
                "cpu_and_scheduling": {
                    "idle_cpu_percent_of_one_core": 0.5,
                    "wakeups_per_sec": 1.0,
                    "wakeups_source": "proc_sched_nr_wakeups",
                    "voluntary_ctxt_switches_per_sec": 2.0,
                    "nonvoluntary_ctxt_switches_per_sec": 0.0,
                    "sched_yield_count": 0,
                    "sched_yield_rate_per_sec": 0.0,
                    "sched_yield_source": "proc_sched",
                    "sched_yield_reason": None,
                    "total_threads": 4,
                    "total_open_fds": 12,
                },
            },
            "timeseries_stats": {},
            "processes": [],
            "cgroups": [],
            "warnings": [],
        }

    def test_empty_target_fails_under_fail_on_budget_even_with_allow_skips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_proc = pathlib.Path(tmp) / "empty_proc"
            empty_proc.mkdir()
            out_json = pathlib.Path(tmp) / "empty.json"
            for extra in ([], ["--allow-skips"]):
                rc = measure.main([
                    "--target", "auto",
                    "--proc-root", str(empty_proc),
                    "--cgroup-root", str(pathlib.Path(tmp) / "no_cgroup"),
                    "--rate-window", "0",
                    "--no-kubectl",
                    "--bpftool-bin", "nonexistent-bpftool",
                    "--fail-on-budget",
                    *extra,
                    "-o", str(out_json),
                ])
                self.assertEqual(rc, 2)
                rep = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertFalse(rep["budget_checks"]["passed"])
                self.assertFalse(rep["budget_checks"]["capture_valid"])
                pss_chk = [c for c in rep["budget_checks"]["checks"] if c["id"] == "adr019_plumbing_pss_hard_ceiling"][0]
                self.assertEqual(pss_chk["status"], "FAIL")

    def test_unreadable_smaps_approximate_pss_and_skip_not_pass_and_cgroup_coverage(self) -> None:
        # 1) Approximate/missing smaps_rollup must propagate and NEVER silently pass ADR-019 hard PSS
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            proc_rk = root / "proc_rk"
            cg_rk = root / "cg_rk"
            proc_rk.mkdir()
            cg_rk.mkdir()
            _write_fake_proc_entry(
                proc_rk, 300, "rustkube", ["/usr/bin/rustkube", "server"],
                pss_kib=20_000, pss_anon_kib=14_000, pss_file_kib=6_000,
                rss_kib=21_000, priv_dirty_kib=13_500, cgroup_rel="/system.slice/rustkube.service",
                omit_smaps=True,
            )
            _write_fake_cgroup(
                cg_rk, "/system.slice/rustkube.service",
                current=22 * measure.MIB, anon=15 * measure.MIB, file_b=6 * measure.MIB,
                shmem=0, slab_unreclaimable=512 * measure.KIB, sock=0, pagetables=128 * measure.KIB,
            )
            out_json = root / "approx.json"
            rc = measure.main([
                "--target", "rustkube",
                "--proc-root", str(proc_rk),
                "--cgroup-root", str(cg_rk),
                "--rate-window", "0",
                "--no-kubectl",
                "--bpftool-bin", "nonexistent-bpftool",
                "--fail-on-budget",
                "--allow-skips",
                "-o", str(out_json),
            ])
            self.assertEqual(rc, 2)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(rep["summary"]["memory_process"]["pss_approximate"])
            self.assertEqual(rep["summary"]["memory_process"]["pss_approximate_processes"], 1)
            self.assertTrue(any("approximate" in w.lower() for w in rep["warnings"]))
            pss_chk = [c for c in rep["budget_checks"]["checks"] if c["id"] == "adr019_plumbing_pss_hard_ceiling"][0]
            self.assertEqual(pss_chk["status"], "FAIL")

        # 2) SKIP != PASS on hard gates unless --allow-skips is explicitly passed
        rep_skip = self._make_valid_rk_report()
        rep_skip["summary"]["ebpf_networking"] = {
            "available": False,
            "reason": "bpftool not found",
            "map_count": None,
            "total_memlock_bytes": None,
            "estimated_bytes": None,
            "maps": [],
        }
        bc_strict = measure.evaluate_budgets(rep_skip, allow_skips=False)
        self.assertFalse(bc_strict["passed"])
        self.assertGreater(bc_strict["skipped_hard_gates"], 0)
        bc_allowed = measure.evaluate_budgets(rep_skip, allow_skips=True)
        self.assertTrue(bc_allowed["passed"])

        # 3) ADR-024 cgroup v2 required field coverage check
        rep_cg = self._make_valid_rk_report()
        rep_cg["summary"]["memory_cgroup_v2"]["pagetables_bytes"] = None
        bc_cg = measure.evaluate_budgets(rep_cg)
        self.assertFalse(bc_cg["passed"])
        cg_chk = [c for c in bc_cg["checks"] if c["id"] == "adr024_cgroup_v2_coverage"][0]
        self.assertEqual(cg_chk["status"], "FAIL")
        self.assertIn("pagetables_bytes", cg_chk["detail"])

    def test_ha_merge_per_node_ebpf_3_0_0_fails_duplicate_rejected_and_node_count(self) -> None:
        # [3, 0, 0] MiB eBPF across 3 nodes MUST FAIL per-node <= 2 MiB/node gate (never pooled to 6 MiB!)
        r1 = self._make_valid_rk_report("node-1", ebpf_bytes=3 * measure.MIB, node_count=3)
        r2 = self._make_valid_rk_report("node-2", ebpf_bytes=0, node_count=3)
        r3 = self._make_valid_rk_report("node-3", ebpf_bytes=0, node_count=3)
        merged_fail = measure.merge_node_reports([r1, r2, r3])
        # node_count MUST be len(reports) == 3, NOT 3+3+3 == 9!
        self.assertEqual(merged_fail["target"]["node_count"], 3)
        self.assertFalse(merged_fail["budget_checks"]["passed"])
        ebpf_chk = [c for c in merged_fail["budget_checks"]["checks"] if c["id"] == "adr024_ebpf_kernel_net_ram"][0]
        self.assertEqual(ebpf_chk["status"], "FAIL")
        self.assertIn("node-1", ebpf_chk["detail"])

        # [1.5, 1.5, 1.5] MiB PASSES
        ok1 = self._make_valid_rk_report("node-1", ebpf_bytes=int(1.5 * measure.MIB))
        ok2 = self._make_valid_rk_report("node-2", ebpf_bytes=int(1.5 * measure.MIB))
        ok3 = self._make_valid_rk_report("node-3", ebpf_bytes=int(1.5 * measure.MIB))
        merged_ok = measure.merge_node_reports([ok1, ok2, ok3])
        self.assertTrue(merged_ok["budget_checks"]["passed"])

        # Duplicate node identities rejected unless allow_duplicate_nodes=True
        with self.assertRaises(ValueError):
            measure.merge_node_reports([ok1, ok1, ok2])
        merged_dup = measure.merge_node_reports([ok1, ok1, ok2], allow_duplicate_nodes=True)
        self.assertEqual(merged_dup["target"]["node_count"], 3)

    def test_coredns_and_aux_excluded_consistently_in_rustkube_and_auto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_dir = pathlib.Path(tmp) / "proc"
            proc_dir.mkdir()
            _write_fake_proc_entry(
                proc_dir, 300, "rustkube", ["/usr/bin/rustkube", "server"],
                pss_kib=24_000, pss_anon_kib=17_000, pss_file_kib=7_000,
                rss_kib=25_000, priv_dirty_kib=16_500, cgroup_rel="/system.slice/rustkube.service",
            )
            _write_fake_proc_entry(
                proc_dir, 301, "rustkube-rt", ["/usr/bin/rustkube-rt"],
                pss_kib=2_000, pss_anon_kib=1_200, pss_file_kib=800,
                rss_kib=2_200, priv_dirty_kib=1_100, cgroup_rel="/system.slice/rustkube.service",
            )
            # External stock CoreDNS (73 MiB) + metrics-server (30 MiB)
            _write_fake_proc_entry(
                proc_dir, 302, "coredns", ["/usr/bin/coredns", "-conf", "/etc/coredns/Corefile"],
                pss_kib=73 * 1024, pss_anon_kib=60 * 1024, pss_file_kib=13 * 1024,
                rss_kib=75 * 1024, priv_dirty_kib=58 * 1024, cgroup_rel="/kubepods.slice/coredns",
            )
            _write_fake_proc_entry(
                proc_dir, 303, "metrics-server", ["/metrics-server"],
                pss_kib=30 * 1024, pss_anon_kib=25 * 1024, pss_file_kib=5 * 1024,
                rss_kib=32 * 1024, priv_dirty_kib=24 * 1024, cgroup_rel="/kubepods.slice/metrics",
            )

            det_auto, procs_auto = measure.discover_processes("auto", str(proc_dir))
            det_rk, procs_rk = measure.discover_processes("rustkube", str(proc_dir))
            self.assertEqual(det_auto, "rustkube")
            self.assertEqual(det_rk, "rustkube")
            self.assertEqual([p["pid"] for p in procs_auto], [p["pid"] for p in procs_rk])

            mem_auto = measure.summarize_process_memory(procs_auto)
            mem_rk = measure.summarize_process_memory(procs_rk)
            self.assertEqual(
                mem_auto["total_plumbing_excl_dns_pss_bytes"],
                mem_rk["total_plumbing_excl_dns_pss_bytes"],
            )
            self.assertEqual(mem_auto["total_plumbing_excl_dns_pss_bytes"], 26_000 * measure.KIB)
            self.assertEqual(mem_auto["external_dns_pss_bytes"], 73 * measure.MIB)

            rep = self._make_valid_rk_report()
            rep["summary"]["memory_process"] = mem_auto
            bc = measure.evaluate_budgets(rep)
            pss_chk = [c for c in bc["checks"] if c["id"] == "adr019_plumbing_pss_hard_ceiling"][0]
            self.assertEqual(pss_chk["status"], "PASS")

    def test_nr_wakeups_drives_wakeups_per_sec_and_proxy_never_fires_hard_gate(self) -> None:
        prev_proc = [{
            "pid": 100, "starttime_ticks": 1, "utime_ticks": 10, "stime_ticks": 5,
            "threads": 2, "open_fds": 8,
            "scheduling": {
                "voluntary_ctxt_switches": 100,
                "nonvoluntary_ctxt_switches": 2,
                "nr_yield": 0,
                "nr_wakeups": 50,
            },
        }]
        curr_proc = [{
            "pid": 100, "starttime_ticks": 1, "utime_ticks": 10, "stime_ticks": 5,
            "threads": 2, "open_fds": 8,
            "scheduling": {
                "voluntary_ctxt_switches": 300,  # 100/s voluntary switches
                "nonvoluntary_ctxt_switches": 2,
                "nr_yield": 0,
                "nr_wakeups": 54,  # 2/s actual wakeups
            },
        }]
        res = measure.compute_cpu_and_scheduling(prev_proc, curr_proc, 2.0, None, {})
        self.assertEqual(res["wakeups_source"], "proc_sched_nr_wakeups")
        self.assertAlmostEqual(res["wakeups_per_sec"], 2.0, places=3)
        self.assertAlmostEqual(res["voluntary_ctxt_switches_per_sec"], 100.0, places=3)

        # Without nr_wakeups -> voluntary_switches_proxy, and hard wakeup gate MUST NOT fire on proxy
        prev_no_wk = [json.loads(json.dumps(prev_proc[0]))]
        curr_no_wk = [json.loads(json.dumps(curr_proc[0]))]
        prev_no_wk[0]["scheduling"]["nr_wakeups"] = None
        curr_no_wk[0]["scheduling"]["nr_wakeups"] = None
        res_proxy = measure.compute_cpu_and_scheduling(prev_no_wk, curr_no_wk, 2.0, None, {})
        self.assertEqual(res_proxy["wakeups_source"], "voluntary_switches_proxy")
        self.assertAlmostEqual(res_proxy["wakeups_per_sec"], 100.0, places=3)

        rep = self._make_valid_rk_report()
        rep["summary"]["cpu_and_scheduling"].update(res_proxy)
        bc = measure.evaluate_budgets(rep, allow_skips=True)
        wk_chk = [c for c in bc["checks"] if c["id"] == "adr024_idle_wakeups_rate"][0]
        self.assertEqual(wk_chk["status"], "SKIP")
        self.assertTrue(bc["passed"])

    def test_per_series_diff_independent_reset_205_recovery_and_missing_inf_fallback(self) -> None:
        # Independent series reset: A: 100->5 (delta 5), B: 100->300 (delta 200) => total delta 205 (NOT 105!)
        t0_text = """
apiserver_request_duration_seconds_bucket{verb="POST",instance="a",le="0.05"} 50
apiserver_request_duration_seconds_bucket{verb="POST",instance="a",le="+Inf"} 100
apiserver_request_duration_seconds_bucket{verb="POST",instance="b",le="0.05"} 50
apiserver_request_duration_seconds_bucket{verb="POST",instance="b",le="+Inf"} 100
go_memstats_alloc_bytes_total{instance="a"} 100
go_memstats_alloc_bytes_total{instance="b"} 100
"""
        t1_text = """
apiserver_request_duration_seconds_bucket{verb="POST",instance="a",le="0.05"} 2
apiserver_request_duration_seconds_bucket{verb="POST",instance="a",le="+Inf"} 5
apiserver_request_duration_seconds_bucket{verb="POST",instance="b",le="0.05"} 150
apiserver_request_duration_seconds_bucket{verb="POST",instance="b",le="+Inf"} 300
go_memstats_alloc_bytes_total{instance="a"} 5
go_memstats_alloc_bytes_total{instance="b"} 300
"""
        r0 = measure.extract_raw_metrics(measure.parse_prometheus_text(t0_text, source="ep1"), ok_endpoints={"ep1"})
        r1 = measure.extract_raw_metrics(measure.parse_prometheus_text(t1_text, source="ep1"), ok_endpoints={"ep1"})
        h_delta = measure.diff_histogram_series(
            r0["api_writes_series"], r1["api_writes_series"], r0["ok_endpoints"], r1["ok_endpoints"]
        )
        self.assertEqual(h_delta[math.inf], 205.0)
        self.assertEqual(h_delta[0.05], 102.0)

        c_delta = measure.diff_counter_series(
            r0["go_alloc_series"], r1["go_alloc_series"], r0["ok_endpoints"], r1["ok_endpoints"]
        )
        self.assertEqual(c_delta, 205.0)

        # Endpoint fails at T1 (ok_endpoints=set()), recovers at T2 with lifetime 10000:
        # Must NOT replay lifetime 10000 into T1->T2 delta!
        r_failed = measure.extract_raw_metrics({}, ok_endpoints=set())
        t2_text = """
apiserver_request_duration_seconds_bucket{verb="POST",le="0.05"} 8000
apiserver_request_duration_seconds_bucket{verb="POST",le="+Inf"} 10000
go_memstats_alloc_bytes_total 10000
"""
        r_recovered = measure.extract_raw_metrics(
            measure.parse_prometheus_text(t2_text, source="ep1"), ok_endpoints={"ep1"}
        )
        h_rec = measure.diff_histogram_series(
            r_failed["api_writes_series"],
            r_recovered["api_writes_series"],
            r_failed["ok_endpoints"],
            r_recovered["ok_endpoints"],
        )
        self.assertEqual(h_rec, {})
        c_rec = measure.diff_counter_series(
            r_failed["go_alloc_series"],
            r_recovered["go_alloc_series"],
            r_failed["ok_endpoints"],
            r_recovered["ok_endpoints"],
        )
        self.assertIsNone(c_rec)

        # Missing +Inf or +Inf == 0 fallback to max finite bucket count
        missing_inf = measure.summarize_histogram_ms({0.01: 50.0, 0.05: 90.0, 0.1: 100.0}, dt_sec=2.0)
        self.assertEqual(missing_inf["count"], 100)
        self.assertAlmostEqual(missing_inf["p50_ms"], 10.0, places=2)
        self.assertAlmostEqual(missing_inf["p95_ms"], 75.0, places=2)
        self.assertAlmostEqual(missing_inf["rate_per_sec"], 50.0, places=2)

        zero_inf = measure.summarize_histogram_ms({0.01: 50.0, 0.05: 100.0, math.inf: 0.0}, dt_sec=1.0)
        self.assertEqual(zero_inf["count"], 100)
        self.assertAlmostEqual(zero_inf["p50_ms"], 10.0, places=2)

    def test_zero_credential_leakage_no_cmdline_and_sanitized_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            proc_dir = root / "proc"
            proc_dir.mkdir()
            _write_fake_proc_entry(
                proc_dir, 100, "k3s-server",
                [
                    "/usr/local/bin/k3s", "server",
                    "--token", "super-secret-k3s-token-xyz",
                    "--datastore-endpoint", "postgres://dbuser:dbpass@10.0.0.5/k3s",
                ],
                pss_kib=500_000, pss_anon_kib=450_000, pss_file_kib=50_000,
                rss_kib=520_000, priv_dirty_kib=440_000, cgroup_rel="/system.slice/k3s.service",
            )
            out_json = root / "report.json"
            rc = measure.main([
                "--target", "k3s",
                "--proc-root", str(proc_dir),
                "--cgroup-root", str(root / "no_cg"),
                "--metrics-url", "http://alice:topsecret@127.0.0.1:1/metrics",
                "--probe-url", "http://bob:hunter2@127.0.0.1:1/healthz",
                "--probe-count", "1",
                "--probe-timeout", "0.2",
                "--rate-window", "0",
                "--no-kubectl",
                "--bpftool-bin", "nonexistent-bpftool",
                "-o", str(out_json),
            ])
            self.assertEqual(rc, 0)
            raw_text = out_json.read_text(encoding="utf-8")
            rep = json.loads(raw_text)
            for secret in ("super-secret-k3s-token-xyz", "dbuser:dbpass", "alice:topsecret", "bob:hunter2"):
                self.assertNotIn(secret, raw_text)
            self.assertEqual(len(rep["processes"]), 1)
            self.assertNotIn("cmdline", rep["processes"][0])
            self.assertEqual(rep["processes"][0]["comm"], "k3s-server")
            self.assertEqual(rep["summary"]["latency"]["synthetic_probe"]["url"], "http://127.0.0.1:1/healthz")

    def test_streaming_stats_hard_cap_2048_wide_range(self) -> None:
        st = measure.StreamingStats(max_exact=100, max_buckets=2048)
        # 6,000 distinct values spanning 20 orders of magnitude (both positive & negative)
        for i in range(1, 3001):
            st.add(1e-5 * (1.0155 ** i))
            st.add(-(1e-5 * (1.0155 ** i)))
        self.assertIsNone(st._exact)
        self.assertEqual(st.count, 6000)
        self.assertLessEqual(st.bucket_count, 2048)
        d = st.to_dict()
        self.assertEqual(d["count"], 6000)
        self.assertIsNotNone(d["p50"])
        self.assertIsNotNone(d["p95"])
        self.assertIsNotNone(d["p99"])

    def test_api_write_p95_no_all_fallback_rss_delta_not_alloc_pleg_labels_and_shim_denominator(self) -> None:
        # 1) API write p95 must NOT fall back to all-request p95 when writes count == 0
        rep = self._make_valid_rk_report()
        rep["summary"]["latency"]["api"]["writes"] = {
            "p50_ms": None, "p95_ms": None, "p99_ms": None, "count": 0, "rate_per_sec": 0.0,
        }
        bc = measure.evaluate_budgets(rep, allow_skips=False)
        w_chk = [c for c in bc["checks"] if c["id"] == "overview_api_write_p95_normal"][0]
        self.assertEqual(w_chk["status"], "SKIP")
        self.assertFalse(bc["passed"])

        # 2) Positive RSS delta without real alloc metrics must NOT become alloc_bytes_per_sec
        prev_mem = {"total_plumbing_rss_bytes": 10 * measure.MIB, "total_plumbing_pss_bytes": 10 * measure.MIB}
        curr_mem = {"total_plumbing_rss_bytes": 15 * measure.MIB, "total_plumbing_pss_bytes": 15 * measure.MIB}
        r0 = measure.extract_raw_metrics({})
        r1 = measure.extract_raw_metrics({})
        _, alloc_obj, _ = measure.compute_latency_alloc_pleg(
            r0, r1, prev_mem, curr_mem, 1.0, {"available": False}, False, []
        )
        self.assertFalse(alloc_obj["available"])
        self.assertIsNone(alloc_obj["alloc_bytes_per_sec"])
        self.assertEqual(alloc_obj["source"], "proc_rss_delta_only")
        self.assertGreater(alloc_obj["rss_delta_bytes_per_sec"], 0.0)

        # 3) PLEG source labeling: relist vs CRI inventory RPC
        cri_t0 = 'kubelet_runtime_operations_total{operation_type="list_podsandbox"} 100\n'
        cri_t1 = 'kubelet_runtime_operations_total{operation_type="list_podsandbox"} 110\n'
        cr0 = measure.extract_raw_metrics(measure.parse_prometheus_text(cri_t0))
        cr1 = measure.extract_raw_metrics(measure.parse_prometheus_text(cri_t1))
        _, _, pleg_cri = measure.compute_latency_alloc_pleg(
            cr0, cr1, prev_mem, curr_mem, 2.0, {"available": False}, True, []
        )
        self.assertEqual(pleg_cri["source"], "cri_inventory_rpc")
        self.assertEqual(pleg_cri["source_kind"], "cri_inventory_rpc")
        self.assertAlmostEqual(pleg_cri["relist_rate_per_sec"], 5.0, places=3)

        # 4) Shim denominator: NEVER divide node-local shim PSS by cluster-wide kubectl pod count!
        mem_k3s = {
            "by_role": {
                "pod_shim": {"count": 26, "pss_bytes": 26 * 18 * measure.MIB, "rss_bytes": 26 * 19 * measure.MIB, "private_dirty_bytes": 0},
                "runtime_daemon": {"count": 1, "pss_bytes": 130 * measure.MIB, "rss_bytes": 135 * measure.MIB},
            }
        }
        # Cluster-wide kubectl=78 (kubectl_node_scoped=False), node-local metrics=26
        sh_local = measure.compute_shim_accounting("k3s", mem_k3s, None, 78, 26, kubectl_node_scoped=False)
        self.assertEqual(sh_local["pod_count"], 26)
        self.assertEqual(sh_local["pod_count_source"], "metrics_kubelet_running_pods")
        self.assertAlmostEqual(sh_local["per_pod_shim_pss_bytes"], 18 * measure.MIB, places=1)
        # Cluster-wide kubectl=78, no metrics -> must use local shim_count=26, NOT 78!
        sh_fallback = measure.compute_shim_accounting("k3s", mem_k3s, None, 78, None, kubectl_node_scoped=False)
        self.assertEqual(sh_fallback["pod_count"], 26)
        self.assertEqual(sh_fallback["pod_count_source"], "shim_process_count")
        self.assertEqual(sh_fallback["ignored_cluster_pod_count"], 78)
        # Node-scoped kubectl=20 (kubectl_node_scoped=True), no metrics -> uses 20!
        sh_scoped = measure.compute_shim_accounting("k3s", mem_k3s, None, 20, None, kubectl_node_scoped=True)
        self.assertEqual(sh_scoped["pod_count"], 20)
        self.assertEqual(sh_scoped["pod_count_source"], "kubectl_node_scoped")

    def test_samples_out_truncates_continuous_perf_yield_consistent_summary_and_bad_optional_inputs(self) -> None:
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
                nr_yield=None, nr_wakeups=0,
            )
            _write_fake_cgroup(
                cg_rk, "/system.slice/rustkube.service",
                current=22 * measure.MIB, anon=15 * measure.MIB, file_b=6 * measure.MIB,
                shmem=0, slab_unreclaimable=512 * measure.KIB, sock=0, pagetables=128 * measure.KIB,
            )

            out_json = root / "cont.json"
            out_jsonl = root / "cont.samples.jsonl"
            # Pre-seed stale lines that MUST be truncated on reuse
            out_jsonl.write_text('{"stale":1}\n{"stale":2}\n{"stale":3}\n', encoding="utf-8")

            perf_calls = []
            orig_perf = measure.probe_sched_yield_perf

            def _fake_perf(pids, duration_sec=1.0):
                perf_calls.append((list(pids), duration_sec))
                time.sleep(min(0.15, duration_sec))
                return (0, None)

            measure.probe_sched_yield_perf = _fake_perf
            try:
                rc = measure.main([
                    "--target", "rustkube",
                    "--proc-root", str(proc_rk),
                    "--cgroup-root", str(cg_rk),
                    "--duration", "0.55s",
                    "--interval", "0.2s",
                    "--probe-sched-yield",
                    "--no-kubectl",
                    "--bpftool-bin", "nonexistent-bpftool",
                    "-o", str(out_json),
                    "--samples-out", str(out_jsonl),
                ])
            finally:
                measure.probe_sched_yield_perf = orig_perf

            self.assertEqual(rc, 0)
            self.assertGreaterEqual(len(perf_calls), 2)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["cpu_and_scheduling"]["sched_yield_source"], "perf_stat")
            self.assertEqual(rep["summary"]["cpu_and_scheduling"]["sched_yield_count"], 0)
            # Reused --samples-out MUST be truncated (no stale lines!)
            jsonl_lines = [json.loads(ln) for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(jsonl_lines), rep["capture"]["sample_count"])
            self.assertTrue(all("stale" not in ln for ln in jsonl_lines))
            # Continuous summary by_role consistency
            mp = rep["summary"]["memory_process"]
            self.assertEqual(
                mp["total_plumbing_pss_bytes"],
                sum(v["pss_bytes"] for v in mp["by_role"].values()),
            )
            self.assertEqual(
                mp["total_plumbing_pss_anon_bytes"],
                sum(v["pss_anon_bytes"] for v in mp["by_role"].values()),
            )
            self.assertEqual(
                mp["total_plumbing_private_dirty_bytes"],
                sum(v["private_dirty_bytes"] for v in mp["by_role"].values()),
            )

            # Interrupted before first tick must still write that 1 sample to JSONL
            early_json = root / "early.json"
            early_jsonl = root / "early.samples.jsonl"
            p = subprocess.Popen(
                [
                    sys.executable,
                    str(HARNESS_DIR / "measure.py"),
                    "--target", "rustkube",
                    "--proc-root", str(proc_rk),
                    "--cgroup-root", str(cg_rk),
                    "--duration", "60s",
                    "--interval", "30s",
                    "--no-kubectl",
                    "--bpftool-bin", "nonexistent-bpftool",
                    "-o", str(early_json),
                    "--samples-out", str(early_jsonl),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            # Wait briefly until JSONL file is opened, then send SIGTERM before first 30s tick
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not early_jsonl.exists():
                time.sleep(0.05)
            time.sleep(0.1)
            p.send_signal(signal.SIGTERM)
            _, stderr = p.communicate(timeout=5.0)
            self.assertEqual(p.returncode, 0, msg=f"stderr={stderr}")
            early_lines = [ln for ln in early_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(early_lines), 1)
            early_rep = json.loads(early_json.read_text(encoding="utf-8"))
            self.assertTrue(early_rep["capture"]["interrupted"])
            self.assertEqual(early_rep["capture"]["sample_count"], 1)

            # Bad SSL cert path degrades gracefully without crashing
            merged_m, statuses = measure.scrape_metrics_endpoints(
                ["https://user:pass@127.0.0.1:6443/metrics"],
                cacert=str(root / "nonexistent-ca.pem"),
            )
            self.assertEqual(merged_m, {})
            self.assertEqual(len(statuses), 1)
            self.assertFalse(statuses[0]["ok"])
            self.assertIn("ssl_context_error", statuses[0]["error"])
            self.assertNotIn("user:pass", statuses[0]["url"])

            syn_bad = measure.run_synthetic_probe(
                "https://user:pass@127.0.0.1:6443/healthz",
                cacert=str(root / "nonexistent-ca.pem"),
            )
            self.assertFalse(syn_bad["available"])
            self.assertIn("ssl_context_error", syn_bad["reason"])
            self.assertNotIn("user:pass", syn_bad["url"])

            # Malformed bpftool integer fields degrade gracefully without crashing
            bad_bpf = root / "bad-bpftool"
            bad_bpf.write_text(
                "#!/bin/sh\n"
                'echo \'[{"id":1,"name":"weird","type":"hash","bytes_key":"bad","bytes_value":null,"max_entries":"NaN","bytes_memlock":true}]\'\n',
                encoding="utf-8",
            )
            os.chmod(bad_bpf, 0o755)
            bpf_res = measure.probe_bpftool(str(bad_bpf))
            self.assertTrue(bpf_res["available"])
            self.assertEqual(bpf_res["map_count"], 1)
            self.assertIsNone(bpf_res["maps"][0]["bytes_memlock"])
            self.assertEqual(bpf_res["maps"][0]["estimated_bytes"], 0)
            self.assertFalse(bpf_res["memlock_complete"])
            self.assertEqual(bpf_res["memlock_missing_maps"], 1)


class TestAstra62PolishFixes(unittest.TestCase):
    """Regression tests for all 8 Astra 6.2 re-verification polish findings."""

    def _make_valid_rk_report(
        self,
        hostname: str = "rk-node-1",
        ebpf_bytes: int = 512 * measure.KIB,
    ) -> dict:
        return TestReviewRegressionFixes()._make_valid_rk_report(
            hostname=hostname, ebpf_bytes=ebpf_bytes
        )

    def test_1_ha_merge_propagates_missing_wakeups_and_sched_yield(self) -> None:
        # Node 2 lacks wakeups and sched_yield -> merged report MUST mark both hard gates SKIP
        # and fail `--merge --fail-on-budget` unless `--allow-skips` is passed.
        n1 = self._make_valid_rk_report("ha-node-1")
        n2 = self._make_valid_rk_report("ha-node-2")
        n3 = self._make_valid_rk_report("ha-node-3")
        n2["summary"]["cpu_and_scheduling"]["wakeups_per_sec"] = None
        n2["summary"]["cpu_and_scheduling"]["wakeups_source"] = None
        n2["summary"]["cpu_and_scheduling"]["sched_yield_count"] = None
        n2["summary"]["cpu_and_scheduling"]["sched_yield_rate_per_sec"] = None
        n2["summary"]["cpu_and_scheduling"]["sched_yield_source"] = None
        n2["summary"]["cpu_and_scheduling"]["sched_yield_reason"] = "nr_yield unavailable"

        merged = measure.merge_node_reports([n1, n2, n3], allow_skips=False)
        cpu = merged["summary"]["cpu_and_scheduling"]
        self.assertFalse(cpu["wakeups_all_nodes_measured"])
        self.assertEqual(cpu["wakeups_missing_nodes"], ["ha-node-2"])
        self.assertFalse(cpu["sched_yield_all_nodes_measured"])
        self.assertEqual(cpu["sched_yield_missing_nodes"], ["ha-node-2"])

        bc = merged["budget_checks"]
        self.assertFalse(bc["passed"])
        self.assertGreaterEqual(bc["skipped_hard_gates"], 2)
        wk_chk = [c for c in bc["checks"] if c["id"] == "adr024_idle_wakeups_rate"][0]
        sy_chk = [c for c in bc["checks"] if c["id"] == "adr024_sched_yield_zero"][0]
        self.assertEqual(wk_chk["status"], "SKIP")
        self.assertIn("ha-node-2", wk_chk["detail"])
        self.assertEqual(sy_chk["status"], "SKIP")
        self.assertIn("ha-node-2", sy_chk["detail"])

        # CLI `--merge --fail-on-budget` exits 2 without `--allow-skips`, exits 0 with `--allow-skips`
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            paths = []
            for idx, doc in enumerate((n1, n2, n3), start=1):
                p = root / f"node-{idx}.json"
                p.write_text(json.dumps(doc), encoding="utf-8")
                paths.append(str(p))
            out_strict = root / "merged-strict.json"
            rc_strict = measure.main(["--merge", *paths, "--fail-on-budget", "-o", str(out_strict)])
            self.assertEqual(rc_strict, 2)
            out_allow = root / "merged-allow.json"
            rc_allow = measure.main(
                ["--merge", *paths, "--fail-on-budget", "--allow-skips", "-o", str(out_allow)]
            )
            self.assertEqual(rc_allow, 0)

        # Positive sched_yield on another node must STILL FAIL even when node-2 is missing
        n1_fail = self._make_valid_rk_report("ha-node-1")
        n1_fail["summary"]["cpu_and_scheduling"]["sched_yield_count"] = 4
        merged_fail = measure.merge_node_reports([n1_fail, n2, n3], allow_skips=True)
        sy_fail = [c for c in merged_fail["budget_checks"]["checks"] if c["id"] == "adr024_sched_yield_zero"][0]
        self.assertEqual(sy_fail["status"], "FAIL")
        self.assertFalse(merged_fail["budget_checks"]["passed"])

    def test_2_legacy_reports_checked_via_process_memory_source_and_affirmative_wakeups_source(self) -> None:
        # 2a) Legacy report missing pss_approximate/smaps_rollup_processes in summary,
        #     but with a stored core process using status_fallback -> MUST FAIL ADR-019!
        legacy_fallback = self._make_valid_rk_report("legacy-1")
        for key in ("pss_approximate", "pss_approximate_processes", "pss_missing_processes", "smaps_rollup_processes"):
            legacy_fallback["summary"]["memory_process"].pop(key, None)
        legacy_fallback["processes"] = [
            {
                "pid": 100,
                "ppid": 1,
                "comm": "rustkube",
                "role": "control_plane",
                "memory_source": "status_fallback",
                "memory": {"pss_bytes": 22 * measure.MIB, "rss_bytes": 24 * measure.MIB},
            },
            {
                "pid": 101,
                "ppid": 1,
                "comm": "rustkube-rt",
                "role": "runtime_daemon",
                "memory_source": "smaps_rollup",
                "memory": {"pss_bytes": 2 * measure.MIB, "rss_bytes": 2 * measure.MIB},
            },
        ]
        bc_fb = measure.evaluate_budgets(legacy_fallback, allow_skips=True)
        self.assertFalse(bc_fb["passed"])
        pss_chk = [c for c in bc_fb["checks"] if c["id"] == "adr019_plumbing_pss_hard_ceiling"][0]
        self.assertEqual(pss_chk["status"], "FAIL")

        # 2b) Legacy report missing summary PSS provenance AND no stored processes -> MUST FAIL!
        legacy_empty_procs = self._make_valid_rk_report("legacy-2")
        for key in ("pss_approximate", "pss_approximate_processes", "pss_missing_processes", "smaps_rollup_processes"):
            legacy_empty_procs["summary"]["memory_process"].pop(key, None)
        legacy_empty_procs["processes"] = []
        bc_unk = measure.evaluate_budgets(legacy_empty_procs, allow_skips=True)
        pss_unk = [c for c in bc_unk["checks"] if c["id"] == "adr019_plumbing_pss_hard_ceiling"][0]
        self.assertEqual(pss_unk["status"], "FAIL")

        # 2c) Legacy report missing summary PSS provenance, but all core stored processes have smaps_rollup -> PASS!
        legacy_valid = self._make_valid_rk_report("legacy-3")
        for key in ("pss_approximate", "pss_approximate_processes", "pss_missing_processes", "smaps_rollup_processes"):
            legacy_valid["summary"]["memory_process"].pop(key, None)
        legacy_valid["processes"] = [
            {
                "pid": 100,
                "ppid": 1,
                "comm": "rustkube",
                "role": "control_plane",
                "memory_source": "smaps_rollup",
                "memory": {"pss_bytes": 22 * measure.MIB, "rss_bytes": 24 * measure.MIB},
            },
        ]
        bc_ok = measure.evaluate_budgets(legacy_valid, allow_skips=False)
        pss_ok = [c for c in bc_ok["checks"] if c["id"] == "adr019_plumbing_pss_hard_ceiling"][0]
        self.assertEqual(pss_ok["status"], "PASS")

        # 2d) Legacy report with wakeups_per_sec present but wakeups_source absent/None -> MUST SKIP (never PASS)!
        legacy_wk = self._make_valid_rk_report("legacy-4")
        legacy_wk["summary"]["cpu_and_scheduling"].pop("wakeups_source", None)
        legacy_wk["summary"]["cpu_and_scheduling"]["wakeups_per_sec"] = 1.2
        bc_wk = measure.evaluate_budgets(legacy_wk, allow_skips=False)
        self.assertFalse(bc_wk["passed"])
        wk_chk = [c for c in bc_wk["checks"] if c["id"] == "adr024_idle_wakeups_rate"][0]
        self.assertEqual(wk_chk["status"], "SKIP")

    def test_3_partial_cgroup_coverage_fails_adr024(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cg_root = pathlib.Path(tmp) / "cg"
            cg_root.mkdir()
            # Sibling A: readable with all 6 required fields
            _write_fake_cgroup(
                cg_root, "/system.slice/rustkube.service",
                current=22 * measure.MIB, anon=15 * measure.MIB, file_b=6 * measure.MIB,
                shmem=0, slab_unreclaimable=512 * measure.KIB, sock=64 * measure.KIB,
                pagetables=128 * measure.KIB,
            )
            # Case A: Sibling B has unreadable/missing memory.stat -> cgroup_coverage_complete=False -> FAIL
            cg_sum, _ = measure.read_cgroup_v2_metrics(
                ["/system.slice/rustkube.service", "/system.slice/rustkube-rt.service"],
                cgroup_root=str(cg_root),
            )
            self.assertTrue(cg_sum["available"])
            self.assertFalse(cg_sum["cgroup_coverage_complete"])
            self.assertEqual(cg_sum["incomplete_cgroups"], ["/system.slice/rustkube-rt.service"])

            rep = self._make_valid_rk_report()
            rep["summary"]["memory_cgroup_v2"] = cg_sum
            bc = measure.evaluate_budgets(rep, allow_skips=True)
            self.assertFalse(bc["passed"])
            cg_chk = [c for c in bc["checks"] if c["id"] == "adr024_cgroup_v2_coverage"][0]
            self.assertEqual(cg_chk["status"], "FAIL")
            self.assertIn("rustkube-rt.service", cg_chk["detail"])

            # Case B: Sibling B has readable memory.stat but is missing pagetables -> MUST NOT silently sum only Sibling A!
            sib_b = cg_root / "system.slice" / "rustkube-rt.service"
            sib_b.mkdir(parents=True, exist_ok=True)
            (sib_b / "memory.current").write_text(f"{4 * measure.MIB}\n", encoding="utf-8")
            (sib_b / "memory.stat").write_text(
                f"anon {2 * measure.MIB}\n"
                f"file {1 * measure.MIB}\n"
                "shmem 0\n"
                f"slab_unreclaimable {128 * measure.KIB}\n"
                f"sock {16 * measure.KIB}\n",
                encoding="utf-8",
            )
            cg_sum_b, _ = measure.read_cgroup_v2_metrics(
                ["/system.slice/rustkube.service", "/system.slice/rustkube-rt.service"],
                cgroup_root=str(cg_root),
            )
            self.assertFalse(cg_sum_b["cgroup_coverage_complete"])
            self.assertEqual(cg_sum_b["incomplete_cgroups"], ["/system.slice/rustkube-rt.service"])
            rep["summary"]["memory_cgroup_v2"] = cg_sum_b
            bc_b = measure.evaluate_budgets(rep, allow_skips=True)
            cg_chk_b = [c for c in bc_b["checks"] if c["id"] == "adr024_cgroup_v2_coverage"][0]
            self.assertEqual(cg_chk_b["status"], "FAIL")

            # Case C: Descendant under a complete ancestor is deduplicated away -> PASS
            cg_sum_c, _ = measure.read_cgroup_v2_metrics(
                ["/system.slice/rustkube.service", "/system.slice/rustkube.service/unreadable-child"],
                cgroup_root=str(cg_root),
            )
            self.assertTrue(cg_sum_c["cgroup_coverage_complete"])
            self.assertEqual(cg_sum_c["incomplete_cgroups"], [])

    def test_4_partial_ebpf_memlock_accounting_never_passes_2mib_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            # 4 KiB exact memlock map + 4 MiB estimated-only map (missing bytes_memlock)
            mixed_bpf = root / "mixed-bpftool"
            mixed_bpf.write_text(
                "#!/bin/sh\n"
                'echo \'[{"id":1,"type":"hash","name":"small_map","bytes_key":4,"bytes_value":4,"max_entries":64,"bytes_memlock":4096},'
                '{"id":2,"type":"hash","name":"big_est_only","bytes_key":64,"bytes_value":64,"max_entries":32768}]\'\n',
                encoding="utf-8",
            )
            os.chmod(mixed_bpf, 0o755)
            res = measure.probe_bpftool(str(mixed_bpf))
            self.assertTrue(res["available"])
            self.assertFalse(res["memlock_complete"])
            self.assertEqual(res["memlock_missing_maps"], 1)
            self.assertEqual(res["exact_memlock_bytes"], 4096)
            self.assertEqual(res["total_memlock_bytes"], 4096 + 4 * measure.MIB)

            rep = self._make_valid_rk_report()
            rep["summary"]["ebpf_networking"] = res
            bc = measure.evaluate_budgets(rep, allow_skips=True)
            self.assertFalse(bc["passed"])
            eb_chk = [c for c in bc["checks"] if c["id"] == "adr024_ebpf_kernel_net_ram"][0]
            self.assertEqual(eb_chk["status"], "FAIL")

            # Even if estimated bytes are small (<= 2 MiB), missing bytes_memlock MUST SKIP (never PASS)
            small_incomplete_bpf = root / "small-incomplete-bpftool"
            small_incomplete_bpf.write_text(
                "#!/bin/sh\n"
                'echo \'[{"id":1,"type":"hash","name":"small_map","bytes_key":4,"bytes_value":4,"max_entries":64,"bytes_memlock":4096},'
                '{"id":2,"type":"hash","name":"unknown_size_map","bytes_key":4,"bytes_value":4,"max_entries":16}]\'\n',
                encoding="utf-8",
            )
            os.chmod(small_incomplete_bpf, 0o755)
            res_small = measure.probe_bpftool(str(small_incomplete_bpf))
            self.assertFalse(res_small["memlock_complete"])
            rep["summary"]["ebpf_networking"] = res_small
            bc_small = measure.evaluate_budgets(rep, allow_skips=False)
            self.assertFalse(bc_small["passed"])
            eb_small_chk = [c for c in bc_small["checks"] if c["id"] == "adr024_ebpf_kernel_net_ram"][0]
            self.assertEqual(eb_small_chk["status"], "SKIP")

    def test_5_shim_denominator_excludes_remote_node_pod_gauges(self) -> None:
        # Multi-node metrics returning remote pods MUST ONLY accept the local node's gauge
        multi_node_prom = """
kubelet_running_pods{node="node-1"} 26
kubelet_running_pods{node="node-2"} 30
kubelet_running_pods{node="node-3"} 22
"""
        parsed_multi = measure.parse_prometheus_text(multi_node_prom, source="http://127.0.0.1:9090/metrics")
        rm_local = measure.extract_raw_metrics(parsed_multi, local_node_names=["node-1"])
        self.assertEqual(rm_local["running_pods_metric"], 26)
        self.assertIsNone(rm_local["running_pods_metric_rejected_reason"])

        # Non-matching local node -> reject completely (never sum 78!)
        rm_nomatch = measure.extract_raw_metrics(parsed_multi, local_node_names=["node-9"])
        self.assertIsNone(rm_nomatch["running_pods_metric"])
        self.assertEqual(rm_nomatch["running_pods_metric_rejected_reason"], "remote_node_label_mismatch")

        # Ambiguous multi-node without explicit local_node_names -> reject (never sum 78!)
        rm_ambig = measure.extract_raw_metrics(parsed_multi)
        self.assertIsNone(rm_ambig["running_pods_metric"])
        self.assertEqual(rm_ambig["running_pods_metric_rejected_reason"], "multi_node_ambiguous")

        # Unlabeled gauges from a local endpoint + a remote endpoint -> accept ONLY local endpoint
        p_local = measure.parse_prometheus_text("kubelet_running_pods 18\n", source="http://127.0.0.1:10250/metrics")
        p_remote = measure.parse_prometheus_text("kubelet_running_pods 55\n", source="http://10.0.0.9:10250/metrics")
        combined = {"kubelet_running_pods": p_local["kubelet_running_pods"] + p_remote["kubelet_running_pods"]}
        rm_comb = measure.extract_raw_metrics(combined, local_node_names=["node-1"])
        self.assertEqual(rm_comb["running_pods_metric"], 18)

        # Remote-only unlabeled endpoint -> rejected
        rm_rem_only = measure.extract_raw_metrics(p_remote, local_node_names=["node-1"])
        self.assertIsNone(rm_rem_only["running_pods_metric"])
        self.assertEqual(rm_rem_only["running_pods_metric_rejected_reason"], "remote_metrics_endpoint")

        # When node-scoped kubectl confirmed local pods, prefer it over a different metrics pod count
        mem_k3s = {
            "by_role": {
                "pod_shim": {"count": 20, "pss_bytes": 20 * 18 * measure.MIB, "rss_bytes": 20 * 19 * measure.MIB, "private_dirty_bytes": 0},
                "runtime_daemon": {"count": 1, "pss_bytes": 130 * measure.MIB, "rss_bytes": 135 * measure.MIB},
            }
        }
        sh = measure.compute_shim_accounting("k3s", mem_k3s, None, 20, 78, kubectl_node_scoped=True)
        self.assertEqual(sh["pod_count"], 20)
        self.assertEqual(sh["pod_count_source"], "kubectl_node_scoped")

    def test_6_sanitize_url_redacts_query_credentials(self) -> None:
        raw = (
            "https://alice:hunter2@127.0.0.1:6443/healthz?"
            "access_token=tok_a&token=tok_b&key=k_c&secret=s_d&password=p_e&"
            "apikey=ak_f&api_key=ak_g&auth=au_h&sig=sig_i&signature=sig_j&"
            "API_KEY=upper_k&verbose=1&timeout=5s"
        )
        clean = measure.sanitize_url(raw)
        assert clean is not None
        for secret in (
            "alice", "hunter2", "tok_a", "tok_b", "k_c", "s_d", "p_e",
            "ak_f", "ak_g", "au_h", "sig_i", "sig_j", "upper_k",
        ):
            self.assertNotIn(secret, clean)
        self.assertIn("access_token=REDACTED", clean)
        self.assertIn("token=REDACTED", clean)
        self.assertIn("key=REDACTED", clean)
        self.assertIn("secret=REDACTED", clean)
        self.assertIn("password=REDACTED", clean)
        self.assertIn("apikey=REDACTED", clean)
        self.assertIn("api_key=REDACTED", clean)
        self.assertIn("auth=REDACTED", clean)
        self.assertIn("sig=REDACTED", clean)
        self.assertIn("signature=REDACTED", clean)
        self.assertIn("API_KEY=REDACTED", clean)
        self.assertIn("verbose=1", clean)
        self.assertIn("timeout=5s", clean)

        # Error text redaction also strips query secrets
        err_clean = measure.sanitize_error_text(f"HTTP Error 401 for {raw}", raw_url=raw)
        self.assertNotIn("tok_a", err_clean)
        self.assertNotIn("hunter2", err_clean)
        self.assertIn("token=REDACTED", err_clean)

        # End-to-end synthetic probe & metrics scrape never serialize query credentials
        syn = measure.run_synthetic_probe(
            "http://127.0.0.1:1/healthz?token=probe_secret_999&api_key=key_888&verbose=1",
            count=1,
            timeout=0.2,
        )
        self.assertNotIn("probe_secret_999", syn["url"] or "")
        self.assertNotIn("key_888", syn["url"] or "")
        self.assertIn("token=REDACTED", syn["url"] or "")
        self.assertIn("api_key=REDACTED", syn["url"] or "")
        self.assertIn("verbose=1", syn["url"] or "")

    def test_7_continuous_perf_sampling_coverage_and_incomplete_skip(self) -> None:
        # 7a) Incomplete continuous perf sampling (e.g. perf fails on 1 of 2 intervals) MUST record
        #     coverage_fraction < 1.0, coverage_complete=False, and mark adr024_sched_yield_zero SKIP!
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
                nr_yield=None, nr_wakeups=0,
            )
            _write_fake_cgroup(
                cg_rk, "/system.slice/rustkube.service",
                current=22 * measure.MIB, anon=15 * measure.MIB, file_b=6 * measure.MIB,
                shmem=0, slab_unreclaimable=512 * measure.KIB, sock=0, pagetables=128 * measure.KIB,
            )

            out_json = root / "partial-perf.json"
            perf_durations = []
            call_idx = {"n": 0}
            orig_perf = measure.probe_sched_yield_perf

            def _flaky_perf(pids, duration_sec=1.0):
                call_idx["n"] += 1
                perf_durations.append(duration_sec)
                time.sleep(min(0.15, duration_sec))
                if call_idx["n"] == 1:
                    return (0, None)
                return (None, "perf_error:busy")

            measure.probe_sched_yield_perf = _flaky_perf
            try:
                rc = measure.main([
                    "--target", "rustkube",
                    "--proc-root", str(proc_rk),
                    "--cgroup-root", str(cg_rk),
                    "--duration", "0.45s",
                    "--interval", "0.2s",
                    "--probe-sched-yield",
                    "--no-samples-file",
                    "--no-kubectl",
                    "--bpftool-bin", "nonexistent-bpftool",
                    "-o", str(out_json),
                ])
            finally:
                measure.probe_sched_yield_perf = orig_perf

            self.assertEqual(rc, 0)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            cpu = rep["summary"]["cpu_and_scheduling"]
            self.assertEqual(cpu["sched_yield_count"], 0)
            self.assertFalse(cpu["sched_yield_coverage_complete"])
            self.assertLess(cpu["sched_yield_coverage_fraction"], 1.0)
            sy_chk = [c for c in rep["budget_checks"]["checks"] if c["id"] == "adr024_sched_yield_zero"][0]
            self.assertEqual(sy_chk["status"], "SKIP")
            self.assertIn("coverage", sy_chk["detail"].lower())

            # 7b) Verify continuous perf covers full interval (> 5s interval is NOT capped at 5.0s!)
            full_durations = []

            def _fast_full_interval_perf(pids, duration_sec=1.0):
                full_durations.append(duration_sec)
                # Terminate immediately after first full-interval call by requesting stop
                return (0, None)

            out_full = root / "full-interval.json"
            args = measure.build_arg_parser().parse_args([
                "--target", "rustkube",
                "--proc-root", str(proc_rk),
                "--cgroup-root", str(cg_rk),
                "--duration", "12s",
                "--interval", "12s",
                "--probe-sched-yield",
                "--no-samples-file",
                "--no-kubectl",
                "--bpftool-bin", "nonexistent-bpftool",
                "-o", str(out_full),
            ])
            args.pretty = True
            runner = measure.HarnessRunner(args)

            def _capture_and_stop(pids, duration_sec=1.0):
                full_durations.append(duration_sec)
                runner.stop_requested = True
                return (0, None)

            measure.probe_sched_yield_perf = _capture_and_stop
            try:
                runner.run()
            finally:
                measure.probe_sched_yield_perf = orig_perf

            self.assertEqual(len(full_durations), 1)
            self.assertGreater(full_durations[0], 10.0)

        # 7c) Direct budget check: coverage_fraction < 1.0 with 0 yields -> SKIP; with >0 yields -> FAIL
        rep_inc = self._make_valid_rk_report()
        rep_inc["summary"]["cpu_and_scheduling"]["sched_yield_source"] = "perf_stat"
        rep_inc["summary"]["cpu_and_scheduling"]["sched_yield_count"] = 0
        rep_inc["summary"]["cpu_and_scheduling"]["sched_yield_coverage_fraction"] = 0.25
        rep_inc["summary"]["cpu_and_scheduling"]["sched_yield_coverage_complete"] = False
        bc_inc = measure.evaluate_budgets(rep_inc, allow_skips=False)
        self.assertFalse(bc_inc["passed"])
        sy_inc = [c for c in bc_inc["checks"] if c["id"] == "adr024_sched_yield_zero"][0]
        self.assertEqual(sy_inc["status"], "SKIP")

        rep_inc["summary"]["cpu_and_scheduling"]["sched_yield_count"] = 2
        bc_inc_fail = measure.evaluate_budgets(rep_inc, allow_skips=True)
        sy_inc_fail = [c for c in bc_inc_fail["checks"] if c["id"] == "adr024_sched_yield_zero"][0]
        self.assertEqual(sy_inc_fail["status"], "FAIL")

    def test_8_excluded_coredns_unreadable_smaps_never_fails_core_pss_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            proc_rk = root / "proc_rk"
            cg_rk = root / "cg_rk"
            proc_rk.mkdir()
            cg_rk.mkdir()
            # Core RustKube processes have exact smaps_rollup
            _write_fake_proc_entry(
                proc_rk, 300, "rustkube", ["/usr/bin/rustkube", "server"],
                pss_kib=22_000, pss_anon_kib=16_000, pss_file_kib=6_000,
                rss_kib=23_000, priv_dirty_kib=15_500, cgroup_rel="/system.slice/rustkube.service",
            )
            _write_fake_proc_entry(
                proc_rk, 301, "rustkube-rt", ["/usr/bin/rustkube-rt"],
                pss_kib=2_000, pss_anon_kib=1_200, pss_file_kib=800,
                rss_kib=2_200, priv_dirty_kib=1_100, cgroup_rel="/system.slice/rustkube.service",
            )
            # External stock CoreDNS & aux_system have UNREADABLE smaps_rollup AND unreadable pod cgroups
            _write_fake_proc_entry(
                proc_rk, 302, "coredns", ["/usr/bin/coredns", "-conf", "/etc/coredns/Corefile"],
                pss_kib=73 * 1024, pss_anon_kib=60 * 1024, pss_file_kib=13 * 1024,
                rss_kib=75 * 1024, priv_dirty_kib=58 * 1024, cgroup_rel="/kubepods.slice/coredns",
                omit_smaps=True,
            )
            _write_fake_proc_entry(
                proc_rk, 303, "metrics-server", ["/metrics-server"],
                pss_kib=30 * 1024, pss_anon_kib=25 * 1024, pss_file_kib=5 * 1024,
                rss_kib=32 * 1024, priv_dirty_kib=24 * 1024, cgroup_rel="/kubepods.slice/metrics",
                omit_smaps=True,
            )
            _write_fake_cgroup(
                cg_rk, "/system.slice/rustkube.service",
                current=26 * measure.MIB, anon=18 * measure.MIB, file_b=7 * measure.MIB,
                shmem=0, slab_unreclaimable=512 * measure.KIB, sock=64 * measure.KIB,
                pagetables=128 * measure.KIB,
            )

            out_json = root / "rk-with-coredns.json"
            rc = measure.main([
                "--target", "rustkube",
                "--proc-root", str(proc_rk),
                "--cgroup-root", str(cg_rk),
                "--rate-window", "0",
                "--no-kubectl",
                "--bpftool-bin", "nonexistent-bpftool",
                "--fail-on-budget",
                "--allow-skips",
                "-o", str(out_json),
            ])
            self.assertEqual(rc, 0)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            mp = rep["summary"]["memory_process"]
            self.assertFalse(mp["pss_approximate"])
            self.assertEqual(mp["pss_approximate_processes"], 0)
            self.assertEqual(mp["pss_missing_processes"], 0)
            self.assertEqual(mp["smaps_rollup_processes"], 2)
            self.assertEqual(mp["excluded_pss_approximate_processes"], 2)
            pss_chk = [c for c in rep["budget_checks"]["checks"] if c["id"] == "adr019_plumbing_pss_hard_ceiling"][0]
            self.assertEqual(pss_chk["status"], "PASS")
            cg_chk = [c for c in rep["budget_checks"]["checks"] if c["id"] == "adr024_cgroup_v2_coverage"][0]
            self.assertEqual(cg_chk["status"], "PASS")

    def test_r3_p1_1_strict_http_url_validation_and_unverified_pod_source(self) -> None:
        # Strict http/https scheme + valid non-empty host required everywhere in measure.py
        for good in (
            "http://127.0.0.1:6443/metrics",
            "https://localhost:10250/metrics",
            "http://[::1]:6443/metrics",
            "https://user:pass@127.0.0.1:6443/healthz",
        ):
            self.assertIsNone(measure.validate_http_url(good), good)

        bad_urls = (
            "data:text/plain,kubelet_running_pods%2067",
            "DATA:text/plain,kubelet_running_pods%2067",
            "file:///etc/hosts",
            "file://localhost/etc/hosts",
            "ftp://127.0.0.1/metrics",
            "http:///metrics",
            "https:///metrics",
            "http://",
            "https://:6443/metrics",
            "http://./metrics",
            "http://../metrics",
            "http://127.0.0.1:99999/metrics",
            "http://127.0.0.1:0/metrics",
            "http://127.0.0.1:abc/metrics",
            "http://127.0.0.1:6443/metrics\r\nX-Test: 1",
            " http://127.0.0.1:6443/metrics",
            "",
            "--merge",
        )
        for bad in bad_urls:
            self.assertIsNotNone(measure.validate_http_url(bad), bad)

        # scrape_metrics_endpoints must reject data:/file:/ftp:/hostless BEFORE urlopen
        merged_m, statuses = measure.scrape_metrics_endpoints(
            [
                "data:text/plain,kubelet_running_pods%2067",
                "file:///etc/hosts",
                "ftp://127.0.0.1/metrics",
                "http:///metrics",
            ]
        )
        self.assertEqual(merged_m, {})
        self.assertEqual(len(statuses), 4)
        for st in statuses:
            self.assertFalse(st["ok"], st)
            self.assertIn("invalid_url:", st["error"] or "", st)

        # run_synthetic_probe rejects non-http(s) URLs before urlopen
        for bad in ("data:text/plain,ok", "file:///etc/hosts", "ftp://127.0.0.1/healthz", "http:///healthz"):
            syn = measure.run_synthetic_probe(bad, count=1, timeout=0.2)
            self.assertFalse(syn["available"], bad)
            self.assertIn("invalid_url:", syn["reason"] or "", bad)

        # _extract_local_running_pods rejects hostless / non-http(s) sources (even with a node label)
        for src in ("data:text/plain,kubelet_running_pods%2067", "file:///tmp/fake.prom", "ftp://127.0.0.1/m", ""):
            p_unlabeled = measure.parse_prometheus_text("kubelet_running_pods 67\n", source=src)
            rm = measure.extract_raw_metrics(p_unlabeled, local_node_names=["node-1"])
            self.assertIsNone(rm["running_pods_metric"], src)
            self.assertEqual(rm["running_pods_metric_rejected_reason"], "unverified_metrics_endpoint", src)

            p_labeled = measure.parse_prometheus_text('kubelet_running_pods{node="node-1"} 67\n', source=src)
            rm_l = measure.extract_raw_metrics(p_labeled, local_node_names=["node-1"])
            self.assertIsNone(rm_l["running_pods_metric"], src)

        # CLI rejects invalid --metrics-url / --probe-url with exit code 2
        with open(os.devnull, "w", encoding="utf-8") as devnull:
            old_stderr = sys.stderr
            sys.stderr = devnull
            try:
                for argv in (
                    ["--metrics-url", "data:text/plain,kubelet_running_pods%2067"],
                    ["--metrics-url", "file:///etc/hosts"],
                    ["--metrics-url", "http:///metrics"],
                    ["--probe-url", "data:text/plain,ok"],
                    ["--probe-url", "file:///etc/hosts"],
                ):
                    with self.assertRaises(SystemExit) as cm:
                        measure.main(argv)
                    self.assertEqual(cm.exception.code, 2, argv)
            finally:
                sys.stderr = old_stderr

    def test_r3_p1_3_positive_shim_pss_preserved_when_shim_count_zero(self) -> None:
        # compute_shim_accounting must NOT zero out positive shim PSS even if shim_count == 0
        mem_forged = {
            "by_role": {
                "pod_shim": {
                    "count": 0,
                    "pss_bytes": 250 * measure.MIB,
                    "rss_bytes": 260 * measure.MIB,
                    "private_dirty_bytes": 200 * measure.MIB,
                },
                "runtime_daemon": {
                    "count": 1,
                    "pss_bytes": 2 * measure.MIB,
                    "rss_bytes": 2 * measure.MIB,
                },
            }
        }
        sh = measure.compute_shim_accounting("rustkube", mem_forged, None, None, 23)
        self.assertEqual(sh["model"], "per_pod_shim")
        self.assertAlmostEqual(sh["per_pod_shim_pss_bytes"], round(250 * measure.MIB / 23, 2), places=2)
        self.assertAlmostEqual(sh["per_pod_shim_rss_bytes"], round(260 * measure.MIB / 23, 2), places=2)

        # merge_node_reports must ALSO preserve positive shim PSS in the merged numerator
        r1 = self._make_valid_rk_report("node-1")
        r2 = self._make_valid_rk_report("node-2")
        r3 = self._make_valid_rk_report("node-3")
        r1["summary"]["shim_accounting"]["shim_process_count"] = 0
        r1["summary"]["shim_accounting"]["shim_total_pss_bytes"] = 250 * measure.MIB
        r1["summary"]["shim_accounting"]["shim_total_rss_bytes"] = 260 * measure.MIB
        merged_rep = measure.merge_node_reports([r1, r2, r3])
        msh = merged_rep["summary"]["shim_accounting"]
        self.assertEqual(msh["model"], "per_pod_shim")
        self.assertEqual(msh["shim_total_pss_bytes"], 250 * measure.MIB)
        # Astra R5 P1-1: per-pod shares are per-node PAIRED ratios; node-1's 0.0 ratio next to 250 MiB of shim
        # PSS is a contradiction, so the cluster share is unknown (fail closed) -- never 0.0, never hidden.
        self.assertIsNone(msh["per_pod_shim_pss_bytes"])
        self.assertIsNone(msh["node_per_pod"][0]["per_pod_shim_pss_bytes"])
        r1["summary"]["shim_accounting"]["per_pod_shim_pss_bytes"] = round(250 * measure.MIB / 26, 2)
        msh = measure.merge_node_reports([r1, r2, r3])["summary"]["shim_accounting"]
        self.assertAlmostEqual(msh["per_pod_shim_pss_bytes"], round(250 * measure.MIB / 26, 2), places=2)

        # Genuine zero-shim rustkube (0 count, 0 PSS, 0 RSS) remains zero_shim with 0.0 per-pod shim PSS
        merged_clean = measure.merge_node_reports(
            [self._make_valid_rk_report("node-1"), self._make_valid_rk_report("node-2"), self._make_valid_rk_report("node-3")]
        )
        self.assertEqual(merged_clean["summary"]["shim_accounting"]["model"], "zero_shim")
        self.assertEqual(merged_clean["summary"]["shim_accounting"]["per_pod_shim_pss_bytes"], 0.0)

    def test_r3_p1_6_kubectl_bin_and_node_scoped_pod_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fake_kubectl = root / "kubectl-custom"
            fake_kubectl.write_text(
                "#!/bin/sh\n"
                "for arg in \"$@\"; do\n"
                "  case \"$arg\" in\n"
                "    version)\n"
                "      echo '{\"serverVersion\":{\"gitVersion\":\"v1.38.0-rustkube\"}}'\n"
                "      exit 0\n"
                "      ;;\n"
                "    --field-selector=status.phase=Running,spec.nodeName=local-worker-a)\n"
                "      echo '{\"items\":[{},{},{},{},{}]}'\n"
                "      exit 0\n"
                "      ;;\n"
                "  esac\n"
                "done\n"
                "exit 1\n",
                encoding="utf-8",
            )
            os.chmod(fake_kubectl, 0o755)
            meta = measure.probe_kubectl_metadata(
                kubeconfig=str(root / "kc"),
                node_name="local-worker-a",
                enabled=True,
                timeout=5.0,
                kubectl_bin=str(fake_kubectl),
            )
            self.assertTrue(meta["available"])
            self.assertTrue(meta["node_scoped"])
            self.assertEqual(meta["running_pods"], 5)
            self.assertEqual(meta["running_pods_scope"], "node")
            self.assertEqual(meta["server_version"], "v1.38.0-rustkube")

            # Injection characters in node_name are rejected
            bad_meta = measure.probe_kubectl_metadata(
                kubeconfig=str(root / "kc"),
                node_name="local-worker-a,status.phase=Failed",
                enabled=True,
                timeout=5.0,
                kubectl_bin=str(fake_kubectl),
            )
            self.assertFalse(bad_meta["node_scoped"])
            self.assertIsNone(bad_meta["running_pods"])


class _RedirectHandler(http.server.BaseHTTPRequestHandler):
    """`/to-local` -> 302 to the counting peer server; `/to-remote` -> 302 to a non-local address."""

    def log_message(self, *_args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        loc = self.server.redirect_targets.get(self.path)  # type: ignore[attr-defined]
        self.send_response(302)
        self.send_header("Location", loc or "/")
        self.send_header("Content-Length", "0")
        self.end_headers()


class _CountingHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        self.server.hits += 1  # type: ignore[attr-defined]
        body = b"kubelet_running_pods 67\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestAstraR4Fixes(unittest.TestCase):
    """Astra R4 P1-3 / P1-5 / P1-6 harness fixes."""

    def _serve(self, handler: type) -> tuple[_ReusableTCPServer, int]:
        srv = _ReusableTCPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, srv.server_address[1]

    def test_r4_p1_6_scrape_and_probe_refuse_redirects(self) -> None:
        peer, peer_port = self._serve(_CountingHandler)
        peer.hits = 0  # type: ignore[attr-defined]
        redir, port = self._serve(_RedirectHandler)
        redir.redirect_targets = {  # type: ignore[attr-defined]
            "/to-local": f"http://127.0.0.1:{peer_port}/metrics",
            # non-local target (TEST-NET-1): refused before any connection is attempted
            "/to-remote": "http://192.0.2.10:10250/metrics",
        }
        for path in ("/to-local", "/to-remote"):
            t0 = time.monotonic()
            parsed, statuses = measure.scrape_metrics_endpoints(
                [f"http://127.0.0.1:{port}{path}"], token="secret-token", timeout=5.0
            )
            self.assertLess(time.monotonic() - t0, 4.0, path)
            self.assertEqual(parsed, {}, path)
            self.assertEqual(len(statuses), 1)
            self.assertFalse(statuses[0]["ok"], path)
            self.assertEqual(statuses[0]["status"], 302, path)
            self.assertIn("redirect_refused", statuses[0]["error"], path)
            self.assertNotIn("192.0.2.10", json.dumps(statuses))  # the redirect target is never recorded
            # The redirect-target pod gauge is never attributed to this node.
            raw = measure.extract_raw_metrics(parsed, ok_endpoints=set(), local_node_names=["n"])
            self.assertIsNone(raw.get("running_pods_metric"))
            syn = measure.run_synthetic_probe(f"http://127.0.0.1:{port}{path}", count=2, timeout=5.0)
            self.assertFalse(syn["available"], path)
            self.assertEqual(syn["errors"], 2, path)
            # Astra R5: the refusal is the diagnostic, never collapsed into all_N_probes_failed
            self.assertEqual(syn["reason"], "redirect_refused:302 (2/2 probes)", path)
            self.assertNotIn("192.0.2.10", json.dumps(syn))
        self.assertEqual(peer.hits, 0)  # type: ignore[attr-defined]
        # control: the peer itself is reachable, so a 0 hit count above means "not followed"
        parsed, statuses = measure.scrape_metrics_endpoints([f"http://127.0.0.1:{peer_port}/metrics"])
        self.assertTrue(statuses[0]["ok"])
        self.assertEqual(peer.hits, 1)  # type: ignore[attr-defined]

    def _fake_rk_node(self, root: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
        proc, cg = root / "proc", root / "cg"
        proc.mkdir()
        cg.mkdir()
        (proc / "meminfo").write_text("MemTotal:       32768000 kB\n", encoding="utf-8")
        _write_fake_proc_entry(proc, 300, "rustkube-server", ["/usr/bin/rustkube-server-single"],
                               pss_kib=24_576, pss_anon_kib=17_408, pss_file_kib=7_168, rss_kib=25_600,
                               priv_dirty_kib=17_000, cgroup_rel="/system.slice/rustkube.service")
        _write_fake_proc_entry(proc, 302, "rustkube-rt", ["/usr/bin/rustkube-rt"], pss_kib=2_048,
                               pss_anon_kib=1_024, pss_file_kib=1_024, rss_kib=2_200, priv_dirty_kib=1_000,
                               cgroup_rel="/system.slice/rustkube.service")
        _write_fake_cgroup(cg, "/system.slice/rustkube.service", current=30 * measure.MIB,
                           anon=20 * measure.MIB, file_b=8 * measure.MIB, shmem=512 * measure.KIB,
                           slab_unreclaimable=measure.MIB, sock=64 * measure.KIB, pagetables=128 * measure.KIB)
        return proc, cg

    def test_r4_p1_5_pod_count_refreshed_and_paired_per_interval(self) -> None:
        """Pods leave mid-capture (30 -> 10): every interval's per-pod runtime share uses ITS OWN pod count,
        never the startup kubectl count."""
        startup_meta = {"available": True, "reason": None, "server_version": "v1.38.0-rustkube",
                        "running_pods": 30, "running_pods_scope": "node", "node_scoped": True}
        calls: list[int] = []

        def interval_pods(*_a: object, **_kw: object) -> dict:
            calls.append(1)
            n = 30 if len(calls) <= 2 else 10  # snapshots 0-1 see 30 pods, later snapshots see 10
            return {"running_pods": n, "node_scoped": True, "reason": None}

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            proc, cg = self._fake_rk_node(root)
            samples = root / "samples.jsonl"
            args = measure.build_arg_parser().parse_args([
                "--target", "rustkube", "--proc-root", str(proc), "--cgroup-root", str(cg),
                "--node-name", "local-worker-a", "--bpftool-bin", "nonexistent-bpftool",
                "--duration", "0.8s", "--interval", "0.2s", "--samples-out", str(samples),
                "-o", str(root / "out.json"),
            ])
            with unittest.mock.patch.object(measure, "probe_kubectl_metadata", return_value=startup_meta), \
                    unittest.mock.patch.object(measure, "probe_kubectl_node_pods", side_effect=interval_pods):
                rep = measure.HarnessRunner(args).run()
            lines = [json.loads(x) for x in samples.read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 3)
        seen = []
        for s in lines:
            sh = s["shim_accounting"]
            rt = s["memory_process"]["by_role"]["runtime_daemon"]["pss_bytes"]
            self.assertEqual(sh["pod_count_source"], "kubectl_node_scoped")
            self.assertEqual(sh["pod_count_node_name"], "local-worker-a")
            self.assertEqual(sh["per_pod_runtime_amortized_pss_bytes"], round(rt / sh["pod_count"], 2))
            seen.append(sh["pod_count"])
        self.assertEqual(seen[0], 30)
        self.assertEqual(seen[-1], 10)
        last = lines[-1]["shim_accounting"]
        rt = lines[-1]["memory_process"]["by_role"]["runtime_daemon"]["pss_bytes"]
        self.assertNotEqual(last["per_pod_runtime_amortized_pss_bytes"], round(rt / 30, 2))
        # The report's per-pod runtime share is the median of the interval-paired ratios.
        ratios = [x["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] for x in lines]
        summary_ratio = rep["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"]
        self.assertGreaterEqual(summary_ratio, min(ratios) - 0.01)
        self.assertLessEqual(summary_ratio, max(ratios) + 0.01)
        self.assertEqual(rep["summary"]["shim_accounting"]["pod_count"], 10)

        # Direct pairing: a snapshot whose interval count is unavailable never falls back to the stale
        # startup count (node-scoped kubectl failed this interval -> next source, never 30).
        runner = measure.HarnessRunner(args)
        with tempfile.TemporaryDirectory() as tmp:
            proc, cg = self._fake_rk_node(pathlib.Path(tmp))
            runner.args.proc_root, runner.args.cgroup_root = str(proc), str(cg)
            with unittest.mock.patch.object(measure, "probe_kubectl_node_pods",
                                            return_value={"running_pods": None, "node_scoped": True,
                                                          "reason": "kubectl_get_pods_failed"}):
                snap = runner._take_raw_snapshot()
            sample = runner._build_interval_sample(None, snap, startup_meta)
        self.assertNotEqual(sample["shim_accounting"]["pod_count"], 30)
        self.assertNotEqual(sample["shim_accounting"]["pod_count_source"], "kubectl_node_scoped")

    def test_r4_p1_3_merge_records_per_node_latency_coverage(self) -> None:
        make = TestReviewRegressionFixes._make_valid_rk_report
        reports = [make(self, hostname=h) for h in ("cov-node-a", "cov-node-b", "cov-node-c")]
        for r in reports[1:]:
            r["summary"]["latency"]["api"]["available"] = False
            r["summary"]["latency"]["api"]["window"] = "cumulative_fallback"
        merged = measure.merge_node_reports(reports)
        api = merged["summary"]["latency"]["api"]
        self.assertTrue(api["available"])  # the worst-node merge alone still looks available ...
        self.assertFalse(api["all_nodes_available"])  # ... but per-node coverage records the gap
        cov = api["node_coverage"]
        self.assertEqual([c["node_index"] for c in cov], [0, 1, 2])
        self.assertEqual([c["available"] for c in cov], [True, False, False])
        self.assertEqual([c["window"] for c in cov][1:], ["cumulative_fallback"] * 2)
        for c in cov:
            self.assertEqual(sorted(c["writes"]), ["count", "p50_ms", "p95_ms", "p99_ms", "rate_per_sec"])
        self.assertNotIn("cov-node", json.dumps(cov))  # index-aligned with merged_nodes, no hostnames


class TestAstraR5Fixes(unittest.TestCase):
    """Astra R5 P1-1 / P1-4 harness fixes (merge keeps paired per-pod ratios and pod-scope provenance)."""

    def _nodes(self, rt_pp: float) -> list:
        make = TestReviewRegressionFixes._make_valid_rk_report
        reports = [make(self, hostname=h) for h in ("pp-node-a", "pp-node-b", "pp-node-c")]
        for r in reports:
            r["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] = rt_pp
        return reports

    def test_r5_p1_1_merge_keeps_worst_node_paired_per_pod_ratio(self) -> None:
        # Each node: 2 MiB runtime median, 26 final pods (~78.8 KiB), but a 2 MiB/pod PAIRED interval median.
        reports = self._nodes(2.0 * measure.MIB)
        sh = measure.merge_node_reports(reports)["summary"]["shim_accounting"]
        self.assertEqual(sh["per_pod_runtime_amortized_pss_bytes"], 2.0 * measure.MIB)
        self.assertNotAlmostEqual(sh["per_pod_runtime_amortized_pss_bytes"],
                                  sh["runtime_daemon_pss_bytes"] / sh["pod_count"], places=0)
        self.assertEqual(sh["per_pod_aggregation"], "worst_node_paired_ratio")
        self.assertEqual([e["node_index"] for e in sh["node_per_pod"]], [0, 1, 2])
        self.assertEqual([e["pod_count"] for e in sh["node_per_pod"]], [26, 26, 26])
        self.assertNotIn("pp-node", json.dumps(sh["node_per_pod"]))  # index-aligned, no hostnames
        # the worst node decides; a node without a finite paired ratio makes the figure unknown
        reports = self._nodes(100.0 * measure.KIB)
        reports[1]["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] = 700.0 * measure.KIB
        sh = measure.merge_node_reports(reports)["summary"]["shim_accounting"]
        self.assertEqual(sh["per_pod_runtime_amortized_pss_bytes"], 700.0 * measure.KIB)
        for bad in (None, float("nan"), -1.0, True):
            reports = self._nodes(100.0 * measure.KIB)
            reports[2]["summary"]["shim_accounting"]["per_pod_runtime_amortized_pss_bytes"] = bad
            sh = measure.merge_node_reports(reports)["summary"]["shim_accounting"]
            self.assertIsNone(sh["per_pod_runtime_amortized_pss_bytes"], bad)
        # zero-shim RustKube nodes keep a 0.0 shim share
        self.assertEqual(sh["per_pod_shim_pss_bytes"], 0.0)

    def test_r5_p1_4_merge_records_whether_pod_scope_was_recorded(self) -> None:
        reports = self._nodes(100.0 * measure.KIB)  # legacy captures: no pod_count_node_name at all
        reports[1]["summary"]["shim_accounting"]["pod_count_node_name"] = None  # recorded: no override
        reports[2]["summary"]["shim_accounting"]["pod_count_node_name"] = "pp-node-c"
        sh = measure.merge_node_reports(reports)["summary"]["shim_accounting"]
        self.assertEqual(sh["node_pod_count_node_name_recorded"], [False, True, True])
        self.assertEqual(sh["node_pod_count_node_names"], [None, None, "pp-node-c"])


class TestAstraR6Fixes(unittest.TestCase):
    """Astra R6 P1-1: the merge labels a node's per-pod share a paired ratio only when it IS the node's recorded
    paired per-interval median (`timeseries_stats.<field>.p50`)."""

    RT = "per_pod_runtime_amortized_pss_bytes"

    def _continuous(self, median: object = "summary", drop: bool = False) -> list:
        reports = TestAstraR5Fixes._nodes(self, 100.0 * measure.KIB)
        for r in reports:
            r["mode"] = "continuous"
            sh = r["summary"]["shim_accounting"]
            r["timeseries_stats"] = {f: {"count": 1440, "p50": sh[f]} for f in measure.PAIRED_MEDIAN_FIELDS}
            if drop:
                del r["timeseries_stats"][self.RT]
            elif median != "summary":
                r["timeseries_stats"][self.RT]["p50"] = median
        return reports

    def test_r6_p1_1_merge_requires_matching_paired_median(self) -> None:
        sh = measure.merge_node_reports(self._continuous())["summary"]["shim_accounting"]
        self.assertEqual(sh[self.RT], 100.0 * measure.KIB)
        self.assertEqual(sh["per_pod_aggregation"], "worst_node_paired_ratio")
        # rounding only (summary: 2 decimals, stats: 3) is the same median
        sh = measure.merge_node_reports(self._continuous(100.0 * measure.KIB + 0.004))["summary"]["shim_accounting"]
        self.assertEqual(sh[self.RT], 100.0 * measure.KIB)
        # a 2 MiB/pod recorded median behind a 100 KiB/pod summary, a missing median (older continuous capture)
        # and a null/bool median are all unknown ratios, never relabelled paired
        for reports in (self._continuous(2.0 * measure.MIB), self._continuous(drop=True),
                        self._continuous(None), self._continuous(True)):
            sh = measure.merge_node_reports(reports)["summary"]["shim_accounting"]
            self.assertIsNone(sh[self.RT])
            self.assertEqual([e[self.RT] for e in sh["node_per_pod"]], [None, None, None])
        # single-shot captures are paired by construction: no recorded median needed
        sh = measure.merge_node_reports(TestAstraR5Fixes._nodes(self, 100.0 * measure.KIB))["summary"]
        self.assertEqual(sh["shim_accounting"][self.RT], 100.0 * measure.KIB)

    def test_r6_p1_1_real_continuous_capture_records_paired_median(self) -> None:
        self.assertIn(self.RT, measure._create_ts_trackers())
        self.assertIn("per_pod_shim_pss_bytes", measure._create_ts_trackers())



class TestAstraR7Fixes(unittest.TestCase):
    """Astra R7 P1: the merge persists each node's paired-median evidence (`node_per_pod[i].
    paired_median_evidence`) so an archived merged report can be re-checked without its source captures."""

    RT = TestAstraR6Fixes.RT
    EV = "paired_median_evidence"

    def test_r7_p1_merge_persists_recorded_median_evidence(self) -> None:
        reports = TestAstraR6Fixes._continuous(self)
        sh = measure.merge_node_reports(reports)["summary"]["shim_accounting"]
        for entry in sh["node_per_pod"]:
            self.assertEqual(entry[self.EV]["capture_mode"], "continuous")
            for field in measure.PAIRED_MEDIAN_FIELDS:
                self.assertEqual(entry[self.EV][field]["paired_by"], "recorded_median")
                self.assertEqual(entry[self.EV][field]["recorded_p50"], entry[field])
        self.assertNotIn("per_pod_shim_rss_bytes", sh["node_per_pod"][0][self.EV])  # only paired fields

    def test_r7_p1_unverified_shares_keep_their_evidence(self) -> None:
        # contradicting median: recorded, but the share is unverified (None) -> the gate fails closed
        sh = measure.merge_node_reports(TestAstraR6Fixes._continuous(self, 2.0 * measure.MIB))["summary"]
        ev = sh["shim_accounting"]["node_per_pod"][0][self.EV][self.RT]
        self.assertEqual(ev, {"recorded_p50": 2.0 * measure.MIB, "paired_by": None})
        # older continuous capture without a median: nothing recorded, nothing verified
        sh = measure.merge_node_reports(TestAstraR6Fixes._continuous(self, drop=True))["summary"]
        self.assertEqual(sh["shim_accounting"]["node_per_pod"][1][self.EV][self.RT],
                         {"recorded_p50": None, "paired_by": None})
        # single-shot capture without a median: paired by construction
        reports = TestAstraR5Fixes._nodes(self, 100.0 * measure.KIB)
        sh = measure.merge_node_reports(reports)["summary"]["shim_accounting"]
        ev = sh["node_per_pod"][2][self.EV]
        self.assertNotEqual(ev["capture_mode"], "continuous")
        self.assertEqual(ev[self.RT], {"recorded_p50": None, "paired_by": "single_snapshot"})



class TestEtcdMutationsLikeForLike(unittest.TestCase):
    """latency.etcd_mutations keeps only committed-mutation operations on both systems (rc17 bench tail)."""

    @staticmethod
    def _key(op: str) -> "measure.SeriesKey":
        return ("ep", "etcd_request_duration_seconds_bucket", (("operation", op), ("resource", "pods")))

    def test_reads_are_excluded_and_ops_seen_recorded(self) -> None:
        prev = {self._key("get"): {0.005: 100.0, math.inf: 100.0},
                self._key("update"): {0.005: 10.0, 0.1: 10.0, math.inf: 10.0}}
        curr = {self._key("get"): {0.005: 1100.0, math.inf: 1100.0},
                self._key("update"): {0.005: 10.0, 0.1: 110.0, math.inf: 110.0},
                self._key("create"): {0.005: 0.0, 0.1: 50.0, math.inf: 50.0}}
        by_op = measure.etcd_op_buckets(prev, curr)
        self.assertEqual(measure._histogram_total(by_op["get"]), 1000.0)
        out = measure.etcd_mutations_summary(by_op, 10.0, "etcd_request_duration_seconds", "delta_window")
        self.assertTrue(out["available"])
        self.assertEqual(out["count"], 150)  # 100 updates + 50 creates; the 1000 gets are not counted
        self.assertEqual(out["ops_seen"], {"create": 50, "get": 1000, "update": 100})
        self.assertGreater(out["p50_ms"], 5.0)  # every mutation was slower than 5 ms
        self.assertAlmostEqual(out["rate_per_sec"], 15.0)

    def test_cumulative_and_unlabelled(self) -> None:
        curr = {("ep", "x", (("le_free", "1"),)): {0.005: 7.0, math.inf: 7.0}}
        out = measure.etcd_mutations_summary(measure.etcd_op_buckets(None, curr), None, None, "single_snapshot")
        self.assertFalse(out["available"])
        self.assertEqual(out["ops_seen"], {"(none)": 7})

    def test_txn_counts_as_mutation(self) -> None:
        curr = {self._key("txn"): {0.025: 4.0, math.inf: 4.0}}
        out = measure.etcd_mutations_summary(measure.etcd_op_buckets(None, curr), None, "m", "w")
        self.assertEqual(out["count"], 4)

    def test_merge_worst_node_and_old_reports(self) -> None:
        def rep(mut):
            lat = {"etcd": {}}
            if mut is not None:
                lat["etcd_mutations"] = mut
            return {"summary": {"latency": lat}}
        a = {"available": True, "metric_name": "m", "ops_seen": {"update": 3}, "p50_ms": 1.0, "p95_ms": 2.0,
             "p99_ms": 9.0, "count": 3, "rate_per_sec": 0.5}
        b = dict(a, ops_seen={"update": 1, "get": 5}, p99_ms=4.0, count=1, rate_per_sec=0.25)
        m = measure._merge_etcd_mutations([rep(a), rep(b), rep(None)])
        self.assertEqual((m["p99_ms"], m["count"], m["rate_per_sec"]), (9.0, 4, 0.75))
        self.assertEqual(m["ops_seen"], {"get": 5, "update": 4})
        self.assertEqual(m["window"], "merged_worst_node")
        none = measure._merge_etcd_mutations([rep(None)])
        self.assertFalse(none["available"])
        self.assertIsNone(none["count"])

    def test_diff_metrics_carry_the_mutation_rows(self) -> None:
        paths = {tuple(p) for _l, _id, p, _d, _u in measure.DIFF_METRICS}
        for q in ("p50_ms", "p95_ms", "p99_ms"):
            self.assertIn(("latency", "etcd_mutations", q), paths)
            self.assertIn(("latency", "etcd", q), paths)

if __name__ == "__main__":
    unittest.main()
