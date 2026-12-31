#!/usr/bin/env python3
"""Offline unit tests of the clusterloader2 harness: `python3 -I tools/clusterloader2/test_unit.py`."""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(HERE))
import cl2report  # noqa: E402
import rk_cluster  # noqa: E402


def load_privacy():
    spec = importlib.util.spec_from_file_location("nc_test_unit", REPO / "tools" / "nightly-conformance" / "test_unit.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class ClusterTest(unittest.TestCase):
    def test_token_and_bootstrap_kubeconfig(self) -> None:
        tok = rk_cluster.make_bootstrap_token()
        self.assertRegex(tok, r"^[a-z0-9]{6}\.[a-z0-9]{16}$")
        kc = rk_cluster.render_bootstrap_kubeconfig("https://127.0.0.1:6443", b"-----BEGIN CERTIFICATE-----\nx\n", tok)
        self.assertIn(f"token: {tok}", kc)
        self.assertIn("server: https://127.0.0.1:6443", kc)
        with self.assertRaises(rk_cluster.SetupError):
            rk_cluster.render_bootstrap_kubeconfig("https://x", b"nope", tok)
        with self.assertRaises(rk_cluster.SetupError):
            rk_cluster.render_bootstrap_kubeconfig("https://x", b"BEGIN CERTIFICATE", "bad")

    def test_server_keeps_durability_defaults(self) -> None:
        argv = rk_cluster.server_argv(pathlib.Path("rustkube"), 6443, 7000, pathlib.Path("d"), pathlib.Path("p"), pathlib.Path("t"))
        self.assertEqual(argv[1:4], ["server", "--ha-cluster", "--disable-agent"])
        self.assertIn("--no-coredns", argv)
        for flag in ("--allow-volatile-wal", "--wal-fdatasync", "--ephemeral", "--wal-slots", "--wal-segment-mib"):
            self.assertNotIn(flag, argv, "the harness must run the server's own WAL/fsync defaults")
        self.assertIn("1=127.0.0.1:7000", argv)

    def test_agent_argv(self) -> None:
        argv = rk_cluster.agent_argv(pathlib.Path("rustkube"), 7, pathlib.Path("d"), pathlib.Path("bk"))
        self.assertEqual(argv[1], "agent")
        self.assertIn("--fake-runtime", argv)
        self.assertEqual(argv[argv.index("--node-name") + 1], "cl2-node-0007")

    @unittest.skipUnless(hasattr(os, "pidfd_open"), "Linux pidfd required")
    def test_teardown_checks_process_identity_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as d, subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE
        ) as child:
            w = pathlib.Path(d)
            c = rk_cluster.Cluster(w, None, None)
            c.state.update(server=child.pid, started={str(child.pid): "stale"})
            c.save()
            c.down(grace=1)
            self.assertIsNone(child.poll())
            c.state["started"][str(child.pid)] = rk_cluster.process_start(child.pid)
            c.save()
            self.assertEqual(rk_cluster.Cluster(w, None, None).down(grace=1)["left"], 0)
            self.assertLess(child.wait(timeout=3), 0)
            self.assertEqual(rk_cluster.Cluster(w, None, None).down(), {"stopped": 0, "left": 0})

    def test_rewrite_kubeconfig_server(self) -> None:
        kc = "clusters:\n- cluster:\n    server: https://0.0.0.0:6443\n  name: x\n"
        self.assertIn("    server: https://127.0.0.1:9\n", rk_cluster.rewrite_kubeconfig_server(kc, "https://127.0.0.1:9"))
        with self.assertRaises(rk_cluster.SetupError):
            rk_cluster.rewrite_kubeconfig_server("nothing", "u")

    def test_ready_nodes(self) -> None:
        def node(name, ready):
            return {"metadata": {"name": name}, "status": {"conditions": [{"type": "Ready", "status": ready}]}}
        nl = {"items": [node("cl2-node-0000", "True"), node("cl2-node-0001", "False"), node("other", "True"),
                        {"metadata": {"name": "cl2-node-0002"}}]}
        self.assertEqual(rk_cluster.ready_nodes(nl), (1, 3))
        self.assertEqual(rk_cluster.ready_nodes({}), (0, 0))


class WaitReadyTest(unittest.TestCase):
    def cluster(self, d: str, ready: list[int], returncode: int) -> tuple[rk_cluster.Cluster, list[tuple[str, ...]]]:
        """A cluster whose `kubectl wait` always exits at once and whose node list steps through `ready`."""
        c = rk_cluster.Cluster(pathlib.Path(d), None, None)
        waits: list[tuple[str, ...]] = []

        def k(*args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
            waits.append(args)
            return subprocess.CompletedProcess(args, returncode, "", "error: boom")

        c.k = k  # type: ignore[method-assign]
        c.node_counts = lambda: (ready.pop(0) if len(ready) > 1 else ready[0], 4)  # type: ignore[method-assign]
        return c, waits

    def test_an_early_kubectl_error_is_not_a_timeout(self) -> None:
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as d, mock.patch.object(rk_cluster.time, "sleep"), \
                contextlib.redirect_stderr(err):
            c, waits = self.cluster(d, [2, 3, 4], 1)
            ok, _, ready = c.wait_ready(4, 300, first=2)
        self.assertEqual((ok, ready, len(waits)), (True, 4, 3))
        self.assertIn("2/4 nodes Ready, waiting on: error: boom", err.getvalue())
        self.assertEqual(waits[0][-2:], ("node/" + rk_cluster.node_name(2), "node/" + rk_cluster.node_name(3)))

    def test_nodes_that_never_get_ready_use_the_whole_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stderr(io.StringIO()):
            c, _ = self.cluster(d, [1], 1)
            ok, secs, ready = c.wait_ready(4, 1.5)
        self.assertEqual((ok, ready), (False, 1))
        self.assertGreaterEqual(secs, 1.5)


class OverridesTest(unittest.TestCase):
    def test_latency_pods_fit_on_fifty_kubemark_nodes(self) -> None:
        text = (HERE / "overrides" / "gha.yaml").read_text()
        v = {k: int(n) for k, n in re.findall(r"^([A-Z_]+): (\d+)$", text, re.M)}
        # kubemark's fixed node size (cadvisor_fake.go) less density's 30 saturation pods of 1m and 10M.
        cpu, memory = 1000 - 30 * 1, 4026531840 - 30 * 10_000_000
        per_node = min(cpu // v["LATENCY_POD_CPU"], memory // (v["LATENCY_POD_MEMORY"] * 1_000_000))
        self.assertGreaterEqual(50 * per_node, v["MIN_LATENCY_PODS"])


class ScrapeTest(unittest.TestCase):
    def test_kubeconfig_certs(self) -> None:
        b = lambda s: base64.b64encode(s.encode()).decode()  # noqa: E731
        flat = {"current-context": "c", "contexts": [{"name": "c", "context": {"cluster": "k", "user": "u"}}],
                "clusters": [{"name": "k", "cluster": {"server": "https://127.0.0.1:1", "certificate-authority-data": b("CA")}}],
                "users": [{"name": "u", "user": {"client-certificate-data": b("CRT"), "client-key-data": b("KEY")}}]}
        with tempfile.TemporaryDirectory() as d:
            files = cl2report.kubeconfig_certs(flat, pathlib.Path(d))
            self.assertEqual(files["server"], "https://127.0.0.1:1")
            self.assertEqual(pathlib.Path(files["key_file"]).read_text(), "KEY")
            self.assertEqual(pathlib.Path(files["key_file"]).stat().st_mode & 0o777, 0o600)
            del flat["users"][0]["user"]["client-key-data"]
            with self.assertRaises(cl2report.UsageError):
                cl2report.kubeconfig_certs(flat, pathlib.Path(d))

    def test_prom_config(self) -> None:
        scrape = {"target": "rustkube", "jobs": [
            {"job": "apiserver", "targets": ["127.0.0.1:6443"], "ca_file": "ca", "cert_file": "c", "key_file": "k"},
            {"job": "etcd", "scheme": "http", "targets": ["x:2381"]}]}
        cfg = json.loads(cl2report.prom_config(scrape, "5s", "/r.yml"))
        self.assertEqual(cfg["rule_files"], ["/r.yml"])
        api, etcd = cfg["scrape_configs"]
        self.assertEqual(api["tls_config"], {"ca_file": "ca", "cert_file": "c", "key_file": "k"})
        self.assertEqual(api["static_configs"][0]["labels"], {"cluster": "rustkube"})
        self.assertNotIn("tls_config", etcd)
        self.assertEqual(etcd["scheme"], "http")

    def test_rules_match_upstream_text(self) -> None:
        rules = cl2report.recording_rules()
        self.assertEqual(len(rules), 6)
        upstream = "\n".join(f"    - expr: |\n        {r['expr']}\n      record: {r['record']}" for r in rules)
        self.assertEqual(cl2report.rules_drift(upstream), [])
        self.assertEqual(len(cl2report.rules_drift(upstream.replace("[1m]", "[2m]"))), 6)
        self.assertIn("apiserver_request_sli_duration_seconds_bucket[1m]", cl2report.rules_file())


class SamplerTest(unittest.TestCase):
    def test_role_of(self) -> None:
        r = cl2report.role_of
        self.assertEqual(r(["/x/rustkube", "server", "--ha-cluster"]), "rk-server")
        self.assertEqual(r(["rustkube-server-single", "server"]), "rk-server")
        self.assertEqual(r(["/x/rustkube", "agent", "--fake-runtime"]), "rk-agent")
        self.assertEqual(r(["/t/kubemark", "--morph=kubelet"]), "hollow-node")
        self.assertEqual(r(["kube-apiserver", "--etcd-servers=x"]), "kube-apiserver")
        self.assertEqual(r(["/usr/bin/kubelet"]), "kind-kubelet")
        self.assertIsNone(r(["bash"]))
        self.assertIsNone(r([]))

    def test_summarize(self) -> None:
        rows = [{"t": 0, "roles": {"rk-server": {"n": 1, "rss": 100 * 2**20, "rss_max1": 100 * 2**20, "cpu": 10.0}}},
                {"t": 10, "roles": {"rk-server": {"n": 1, "rss": 300 * 2**20, "rss_max1": 300 * 2**20, "cpu": 25.0},
                                    "rk-agent": {"n": 2, "rss": 40 * 2**20, "rss_max1": 25 * 2**20, "cpu": 1.0}}}]
        s = cl2report.summarize_samples(rows)
        self.assertEqual(s["rk-server"]["cpu_cores_mean"], 1.5)
        self.assertEqual(s["rk-server"]["rss_mib_peak_total"], 300.0)
        self.assertEqual(s["rk-agent"]["procs_max"], 2)
        self.assertIsNone(s["rk-agent"]["cpu_cores_mean"])  # one sample: no window
        self.assertEqual(cl2report.summarize_samples([]), {})


class EvaluateTest(unittest.TestCase):
    def test_thresholds(self) -> None:
        self.assertEqual(cl2report.slo_threshold_s("GET", "resource"), 1.0)
        self.assertEqual(cl2report.slo_threshold_s("LIST", "namespace"), 5.0)
        self.assertEqual(cl2report.slo_threshold_s("LIST", "cluster"), 30.0)
        self.assertEqual(cl2report.prom_duration(0.2), "1s")
        self.assertEqual(cl2report.prom_duration(61.1), "62s")

    def test_api_calls_uses_cl2_queries(self) -> None:
        seen = []
        pods_list = {"verb": "LIST", "scope": "namespace", "resource": "pods", "subresource": ""}
        pod_get = {"verb": "GET", "scope": "resource", "resource": "pods", "subresource": ""}

        def q(query: str, at: float):
            seen.append(query)
            if query.startswith("histogram_quantile(0.99"):
                return [{"metric": pods_list, "value": [at, "6.5"]}, {"metric": pod_get, "value": [at, "NaN"]}]
            if query.startswith("histogram_quantile"):
                return [{"metric": pod_get, "value": [at, "0.01"]}]
            if query.startswith("quantile_over_time"):
                return [{"metric": pod_get, "value": [at, "0.02"]},
                        {"metric": pods_list, "value": [at, "6.5"]}]
            if "_count{" in query:
                return [{"metric": pods_list, "value": [at, "10"]}, {"metric": pod_get, "value": [at, "100"]}]
            if 'le="5"' in query:
                return [{"metric": pods_list, "value": [at, "7"]}]
            if 'le="1"' in query:
                return [{"metric": pod_get, "value": [at, "100"]}]
            return []

        r = cl2report.api_calls(q, cl2report.SLI_METRIC, 1000.0, 1900.0)
        self.assertIn("histogram_quantile(0.99, sum(rate(apiserver_request_sli_duration_seconds_bucket{"
                      + cl2report.CL2_FILTERS + "}[900s])) by (resource,  subresource, verb, scope, le))", seen)
        self.assertTrue(any(s.startswith("quantile_over_time(0.99, apiserver:apiserver_request_sli_latency_1m:histogram_quantile{")
                            and s.endswith("[600s])") for s in seen), seen)
        lst = r["calls"]["LIST|namespace|pods|"]
        self.assertEqual((lst["p99_s"], lst["count"], lst["slow_count"]), (6.5, 10, 3))
        get = r["calls"]["GET|resource|pods|"]
        self.assertNotIn("p99_s", get)  # NaN dropped
        self.assertEqual(get["sli_p99_s"], 0.02)
        self.assertEqual(r["slo_violations"], [{"call": "LIST|namespace|pods|", "p99_s": 6.5, "threshold_s": 5.0}])
        self.assertTrue(r["present"])

    def test_metric_gaps(self) -> None:
        names = {"apiserver_request_duration_seconds_bucket", "apiserver_request_total"}
        gaps = cl2report.metric_gaps(names, lambda m: {"verb", "resource"} if m == "apiserver_request_total"
                                     else {"resource", "subresource", "verb", "scope", "le"})
        by = {g["metric"]: g for g in gaps}
        self.assertEqual(by["apiserver_request_sli_duration_seconds_bucket"]["problem"], "missing")
        self.assertEqual(by["apiserver_request_total"]["problem"], "lacks labels ['code']")
        self.assertNotIn("apiserver_request_duration_seconds_bucket", by)

    def test_raw_scrape_explains_empty_core_group_only_for_present_series(self) -> None:
        name = "apiserver_watch_list_duration_seconds_bucket"
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)
            (path / "metrics-apiserver.txt").write_text(
                name + r'{group="",resource="nodes",other="fake=\"\"",le="1"} 20' + "\n")
            raw = cl2report.empty_labels(path)
            self.assertEqual(raw, {name: {"group"}})
            observed = {"resource", "version", "scope", "le"}
            gaps = cl2report.metric_gaps({name}, lambda m: observed | raw[m])
            self.assertNotIn(name, {g["metric"] for g in gaps})
            missing = cl2report.metric_gaps(set(), lambda m: raw[m])
            self.assertIn(name, {g["metric"] for g in missing})

    def test_parse_cl2_report(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            (p / "PodStartupLatency_PodStartupLatency_load_2026-12-10T10:00:00Z.json").write_text(json.dumps(
                {"version": "1.0", "dataItems": [{"data": {"Perc50": 1.0, "Perc90": 2.0, "Perc99": 3.0}, "unit": "ms",
                                                  "labels": {"Metric": "pod_startup"}}]}))
            (p / "SchedulingThroughput_load_2026-12-10T10:00:00Z.json").write_text(
                json.dumps({"perc50": 40.0, "perc90": 50.0, "perc99": 55.0, "max": 60.0}))
            (p / "junit.xml").write_text('<testsuite><testcase name="load: [step: 01] a" time="12.5"/>'
                                         '<testcase name="b" time="1"><failure message="boom"/></testcase></testsuite>')
            r = cl2report.parse_cl2_report(p)
        self.assertEqual(r["measurements"]["PodStartupLatency_PodStartupLatency_load"]["pod_startup"]["Perc99"], 3.0)
        self.assertEqual(r["measurements"]["SchedulingThroughput_load"]["throughput"]["max"], 60.0)
        self.assertEqual(r["steps"][0], {"name": "load: [step: 01] a", "time_s": 12.5, "failed": False})
        self.assertEqual(r["failures"], [{"step": "b", "message": "boom"}])

    def test_compare_renders_both_sides(self) -> None:
        side = lambda p99: {"target": "rustkube", "config": "load", "duration_s": 650.0, "cl2_exit": 0, "cluster": {"nodes_ready": 50},  # noqa: E731
                            "api": {cl2report.SLI_METRIC: {"calls": {"GET|resource|pods|": {"p99_s": p99, "count": 5}},
                                                           "present": True, "measured_calls": 1, "slo_violations": []}},
                            "cl2": {"measurements": {"M": {"pod_startup": {"unit": "ms", "Perc99": p99}}},
                                    "steps": [{"name": "s", "time_s": p99}], "failures": []},
                            "usage": {"rk-server": {"cpu_cores_mean": 1.0}}}
        rk, up = side(0.5), side(0.25)
        rk["metric_gaps"] = [{"metric": "x_bucket", "problem": "missing", "consumer": "C"}]
        text = cl2report.render_summary(rk, up, "note")
        self.assertIn(r"| api[sli] GET\|resource\|pods\| | p99_s | 0.500 | 0.250 | 2.00 |", text)
        self.assertIn("`x_bucket` missing -> C", text)
        self.assertIn("| step s | time_s |", text)
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "rk.json").write_text(json.dumps(rk))
            args = ["compare", "--rk", f"{d}/rk.json", "--out", f"{d}/o"]
            output = pathlib.Path(d) / "o"
            self.assertEqual(cl2report.main(args), 0)
            summary = (output / "summary.txt").read_text()
            self.assertIn("Upstream comparison was disabled", summary)
            self.assertIn("0 latency violations across 1 measured", summary)
            self.assertEqual(cl2report.main(args + ["--up", f"{d}/none.json"]), 5)
            self.assertIn("Upstream missing", (output / "summary.txt").read_text())
            self.assertEqual(cl2report.main(args + ["--config", "density"]), 5)
            (pathlib.Path(d) / "rk.json").write_text("{")
            self.assertEqual(cl2report.main(args), 5)
            self.assertIn("RustKube missing", (output / "summary.txt").read_text())

    def test_sli_requires_a_window_a_finite_quantile_and_volume(self) -> None:
        for duration, p99, count in [(300, "0.05", "20"), (900, "NaN", "20"),
                                     (900, "1.2", "0"), (900, "0", "NaN")]:
            seen = []

            def q(query, at):
                seen.append(query)
                value = p99 if query.startswith("quantile_over_time") else count if "_count{" in query else "8.2"
                return [{"metric": {"verb": "GET", "scope": "resource", "resource": "pods"}, "value": [at, value]}]

            data = cl2report.api_calls(q, cl2report.SLI_METRIC, 0.0, duration)
            self.assertEqual(data["measured_calls"], 0)
            self.assertIsNone(data["slo_violations"])
            self.assertEqual(any(x.startswith("quantile_over_time") for x in seen), duration > 300)

    def test_scale_and_workload_must_match(self) -> None:
        side = {"target": "rustkube", "config": "load", "duration_s": 900, "cl2_exit": 0,
                "cl2": {"steps": [{"name": "load", "time_s": 1}]},
                "cluster": {"nodes_ready": 50, "nodes_wanted": 50},
                "api": {cl2report.SLI_METRIC: {"present": True, "measured_calls": 1, "slo_violations": []}}}
        self.assertEqual(cl2report.assess(side)["status"], "passed")
        for change in [{"config": "density"}, {"cluster": {"nodes_ready": 5, "nodes_wanted": 5}}]:
            with tempfile.TemporaryDirectory() as d:
                root = pathlib.Path(d)
                (root / "rk").write_text(json.dumps(side))
                (root / "up").write_text(json.dumps({**side, "target": "upstream", **change}))
                self.assertEqual(cl2report.main(["compare", "--rk", str(root / "rk"),
                                                "--up", str(root / "up"), "--out", d]), 5)
                self.assertEqual(json.loads((root / "compare.json").read_text())["rows"], [])
                self.assertIn("Comparison withheld", (root / "summary.txt").read_text())
        side["cluster"]["nodes_ready"] = 49
        self.assertEqual(cl2report.assess(side)["status"], "failed")

    def test_compare_fails_closed_and_keeps_artifacts(self) -> None:
        ok = {"target": "rustkube", "duration_s": 900, "cl2_exit": 0, "config": "load",
              "cl2": {"steps": [{"name": "run", "time_s": 1}], "failures": []}}
        violation = {"call": "PUT|resource|pods|status", "p99_s": 2, "threshold_s": 1}
        for change, expected in [
            ({"api": {}}, "incomplete"), ({"cl2_exit": 124}, "failed"),
            ({"cl2": {"steps": []}}, "incomplete"), ({"query_errors": ["query failed"]}, "incomplete"),
            ({"window_error": "unusable timestamps",
              "api": {cl2report.SLI_METRIC: {"present": True, "measured_calls": 1,
                                               "slo_violations": []}}}, "incomplete"),
            ({"cl2": {"failures": [{"step": "x", "message": "failed"}]}}, "failed"),
            ({"api": {cl2report.SLI_METRIC: {"present": True, "measured_calls": 1,
                                             "slo_violations": [violation]}}}, "failed"),
        ]:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as d:
                path = pathlib.Path(d)
                (path / "rk.json").write_text(json.dumps({**ok, **change}))
                self.assertEqual(cl2report.main(["compare", "--rk", str(path / "rk.json"), "--out", d]), 5)
                report = json.loads((path / "compare.json").read_text())
                self.assertEqual(report["assessment"]["rustkube"]["status"], expected)
                self.assertNotIn("0 latency violations", (path / "summary.txt").read_text())

    def test_workload_window_excludes_disposal_and_handles_new_year(self) -> None:
        start = dt.datetime(2026, 12, 31, 23, 56, tzinfo=dt.timezone.utc).timestamp()
        with tempfile.TemporaryDirectory() as d:
            log = pathlib.Path(d) / "clusterloader.log"
            log.write_text('I1231 23:56:10.000000    7 simple_test_executor.go:162] '
                           'Step "[step: 01] Starting measurements" started\n')
            self.assertEqual(cl2report.execution_info(log, start, start + 320), (None, 0))
            with log.open("a") as f:
                f.write('E1231 23:58:15.123456    7 resource_gather_worker.go:64] error while reading data from node\n'
                        'I0101 00:00:12.000000    7 simple_test_executor.go:183] '
                        'Step "[step: 14] Collecting measurements" ended\n'
                        'I0101 00:01:12.000000    7 clusterloader.go:276] Test Finished\n')
            self.assertEqual(cl2report.execution_info(log, start, start + 320), ((start + 10, start + 252), 1))
            self.assertEqual(cl2report.execution_info(log, start, start + 250), (None, 1))
            out = pathlib.Path(d) / "result.json"
            (pathlib.Path(d) / "junit.xml").write_text('<testsuite><testcase name="ok"/></testsuite>')
            args = ["evaluate", "--prom", "unused", "--start", str(start), "--end", str(start + 320),
                    "--target", "rustkube", "--config", "density", "--cl2-report", d, "--cl2-exit", "0",
                    "--execution-log", str(log), "--out", str(out)]
            with mock.patch.object(cl2report, "prom_get", return_value=[]), \
                    mock.patch.object(cl2report, "prom_query", return_value=[]) as query:
                self.assertEqual(cl2report.main(args), 5)
                self.assertTrue(all(call.args[2] == start + 252 for call in query.call_args_list))
            result = json.loads(out.read_text())
            self.assertEqual(result["duration_s"], 242)
            self.assertEqual(result["command_duration_s"], 320)
            self.assertEqual(result["assessment"]["status"], "incomplete")
            self.assertEqual(result["kubelet_read_failures"], 1)
            result["cl2"]["measurements"]["ResourceUsageSummary_density"] = {"CPU": {"Perc99": 0.1}}
            summary = cl2report.render_summary(result, {}, "", upstream=False)
            self.assertIn("Kubelet resource data is incomplete", summary)
            self.assertNotIn("ResourceUsageSummary", summary)

    def test_junit_errors_and_unusable_reports(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)
            junit = path / "junit.xml"
            junit.write_text("<testsuite><testcase><error>bad</error></testcase>"
                             "<testcase><skipped/></testcase></testsuite>")
            report = cl2report.parse_cl2_report(path)
            self.assertEqual(len(report["steps"]), 1)
            self.assertEqual(report["failures"][0]["message"], "bad")
            junit.write_text("<broken>")
            self.assertIn("error", cl2report.parse_cl2_report(path))


class EntryPointsTest(unittest.TestCase):
    def run_sh(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", *args], capture_output=True, text=True, timeout=30, check=False)

    def test_run_rejects_previous_metrics_and_results(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d)
            (work / "scrape.json").write_text("{}")
            (work / "result.json").write_text("previous")
            result = self.run_sh(str(HERE / "run-cl2.sh"), "--tools", d, "--work", d, "--config",
                                 "load", "--nodes", "50", "--target", "rustkube", "--out", d)
            self.assertEqual(result.returncode, 4)
            self.assertIn("fresh --out", result.stderr)
            self.assertEqual((work / "result.json").read_text(), "previous")

    def test_kind_down_only_removes_this_runs_recorded_cluster(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d)
            tool = work / "kind"
            tool.write_text('#!/bin/sh\necho "$*" >> "$(dirname "$0")/calls"\n')
            tool.chmod(0o700)
            args = (str(HERE / "kind-cluster.sh"), "down", "--tools", d, "--work", d)
            marker = work / "kind-name"
            marker.write_text("other-cluster")
            self.assertEqual(self.run_sh(*args).returncode, 4)
            self.assertFalse((work / "calls").exists())
            marker.write_text("cl2-up-aabbcc123456")
            for _ in range(2):
                self.assertEqual(self.run_sh(*args).returncode, 0)
            calls = (work / "calls").read_text().splitlines()
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[-1], "delete cluster --name cl2-up-aabbcc123456")

    def test_help_and_usage_errors(self) -> None:
        for script in ("build-tools.sh", "kind-cluster.sh", "run-cl2.sh"):
            r = self.run_sh(str(HERE / script), "--help")
            self.assertEqual(r.returncode, 0, (script, r.stderr))
            self.assertIn("Usage" if script != "kind-cluster.sh" else "kind-cluster.sh up", r.stdout)
        self.assertEqual(self.run_sh(str(HERE / "build-tools.sh")).returncode, 2)
        self.assertEqual(self.run_sh(str(HERE / "kind-cluster.sh"), "nope").returncode, 2)
        self.assertEqual(self.run_sh(str(HERE / "run-cl2.sh"), "--config", "x").returncode, 2)
        self.assertEqual(rk_cluster.main(["up", "--bin-dir", "/nonexistent", "--kubectl", "k", "--work", "w", "--nodes", "1"]), 2)

    def test_pins(self) -> None:
        pins = dict(l.split("=", 1) for l in (HERE / "pins.env").read_text().splitlines() if l and not l.startswith("#"))
        self.assertRegex(pins["PERF_TESTS_SHA"], r"^[0-9a-f]{40}$")
        for k in ("KIND_SHA256", "KUBECTL_SHA256", "PROMETHEUS_SHA256"):
            self.assertRegex(pins[k], r"^[0-9a-f]{64}$")
        discovery = (REPO / "crates" / "rk-apiserver" / "src" / "discovery.rs").read_text()
        self.assertIn(f'pub const KUBE_VERSION: &str = "{pins["K8S_VERSION"]}"', discovery)
        self.assertIn('"$KIND_SHA256"', (HERE / "build-tools.sh").read_text())


class PrivacyTest(unittest.TestCase):
    def test_no_private_identifiers_or_markdown(self) -> None:
        nc = load_privacy()
        self.assertEqual(nc.privacy_findings([HERE]), [])
        self.assertEqual([p for p in HERE.rglob("*") if p.suffix.lower() in (".md", ".markdown")], [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
