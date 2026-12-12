#!/usr/bin/env python3
"""Offline unit tests of the clusterloader2 harness: `python3 -I tools/clusterloader2/test_unit.py`."""
from __future__ import annotations

import base64
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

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
        for flag in ("--allow-volatile-wal", "--wal-fdatasync", "--ephemeral", "--wal-slots", "--wal-segment-mib"):
            self.assertNotIn(flag, argv, "the harness must run the server's own WAL/fsync defaults")
        self.assertIn("1=127.0.0.1:7000", argv)

    def test_agent_argv(self) -> None:
        argv = rk_cluster.agent_argv(pathlib.Path("rustkube"), 7, pathlib.Path("d"), pathlib.Path("bk"))
        self.assertEqual(argv[1], "agent")
        self.assertIn("--fake-runtime", argv)
        self.assertEqual(argv[argv.index("--node-name") + 1], "cl2-node-0007")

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
                return [{"metric": pod_get, "value": [at, "0.02"]}]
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
        side = lambda p99: {"config": "load", "duration_s": 100.0, "cluster": {"nodes_ready": 50},  # noqa: E731
                            "api": {cl2report.SLI_METRIC: {"calls": {"GET|resource|pods|": {"p99_s": p99, "count": 5}},
                                                           "slo_violations": []}},
                            "cl2": {"measurements": {"M": {"pod_startup": {"unit": "ms", "Perc99": p99}}},
                                    "steps": [{"name": "s", "time_s": p99}], "failures": []},
                            "usage": {"rk-server": {"cpu_cores_mean": 1.0}}}
        rk, up = side(0.5), side(0.25)
        rk["metric_gaps"] = [{"metric": "x_bucket", "problem": "missing", "consumer": "C"}]
        text = cl2report.render_summary(rk, up, "note")
        self.assertIn("| api[sli] GET|resource|pods| | p99_s | 0.500 | 0.250 | 2.00 |", text)
        self.assertIn("`x_bucket` missing -> C", text)
        self.assertIn("| step s | time_s |", text)
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "rk.json").write_text(json.dumps(rk))
            self.assertEqual(cl2report.main(["compare", "--rk", f"{d}/rk.json", "--up", f"{d}/none.json", "--out", f"{d}/o"]), 0)
            self.assertIn("RustKube", (pathlib.Path(d) / "o" / "summary.txt").read_text())


class EntryPointsTest(unittest.TestCase):
    def run_sh(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", *args], capture_output=True, text=True, timeout=30, check=False)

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
        kind_sh = (REPO / "tools" / "e2e-extended" / "run-upstream-kind.sh").read_text()
        self.assertIn(f"KIND_SHA256={pins['KIND_SHA256']}", kind_sh, "keep the kind pin in step with e2e-extended")
        self.assertIn(f"K8S={pins['K8S_VERSION']}", kind_sh)


class PrivacyTest(unittest.TestCase):
    def test_no_private_identifiers_or_markdown(self) -> None:
        nc = load_privacy()
        self.assertEqual(nc.privacy_findings([HERE]), [])
        self.assertEqual([p for p in HERE.rglob("*") if p.suffix.lower() in (".md", ".markdown")], [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
