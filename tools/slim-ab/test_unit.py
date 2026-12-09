"""Unit tests for tools/slim-ab/bench.py (pure helpers; no server, no root)."""

import base64
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bench  # noqa: E402


class Percentile(unittest.TestCase):
    def test_nearest_rank(self):
        xs = [float(i) for i in range(1, 101)]
        self.assertEqual(bench.percentile(xs, 50), 50.0)
        self.assertEqual(bench.percentile(xs, 95), 95.0)
        self.assertEqual(bench.percentile(xs, 100), 100.0)
        self.assertEqual(bench.percentile([3.0, 1.0, 2.0], 0), 1.0)

    def test_single_and_empty(self):
        self.assertEqual(bench.percentile([7.0], 99), 7.0)
        with self.assertRaises(ValueError):
            bench.percentile([], 50)


class Order(unittest.TestCase):
    def test_rotation_visits_every_position(self):
        labels = ["a", "b", "c"]
        self.assertEqual(bench.round_order(labels, 0), ["a", "b", "c"])
        self.assertEqual(bench.round_order(labels, 1), ["b", "c", "a"])
        self.assertEqual(bench.round_order(labels, 3), ["a", "b", "c"])
        firsts = {bench.round_order(labels, r)[0] for r in range(3)}
        self.assertEqual(firsts, set(labels))


class Bins(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(bench.parse_bins(["release=/a", "slim=/b=c"]),
                         [("release", "/a"), ("slim", "/b=c")])

    def test_rejects_bad_and_duplicate(self):
        for bad in (["release"], ["=/a"], ["release="]):
            with self.assertRaises(ValueError):
                bench.parse_bins(bad)
        with self.assertRaises(ValueError):
            bench.parse_bins(["x=/a", "x=/b"])


class Kubeconfig(unittest.TestCase):
    def cfg(self, user):
        return {"current-context": "c",
                "contexts": [{"name": "c", "context": {"cluster": "k", "user": "u"}}],
                "clusters": [{"name": "k", "cluster": {
                    "server": "https://127.0.0.1:6443",
                    "certificate-authority-data": base64.b64encode(b"CA").decode()}}],
                "users": [{"name": "u", "user": user}]}

    def test_embedded_client_cert(self):
        with tempfile.TemporaryDirectory() as d:
            c = bench.client_from_kubeconfig(self.cfg({
                "client-certificate-data": base64.b64encode(b"CERT").decode(),
                "client-key-data": base64.b64encode(b"KEY").decode()}), pathlib.Path(d))
            self.assertEqual((c["host"], c["port"], c["token"]), ("127.0.0.1", 6443, None))
            self.assertEqual(pathlib.Path(c["ca"]).read_bytes(), b"CA")
            self.assertEqual(pathlib.Path(c["cert"]).read_bytes(), b"CERT")
            self.assertEqual(pathlib.Path(c["key"]).read_bytes(), b"KEY")

    def test_token_user(self):
        with tempfile.TemporaryDirectory() as d:
            c = bench.client_from_kubeconfig(self.cfg({"token": "t"}), pathlib.Path(d))
            self.assertEqual(c["token"], "t")
            self.assertIsNone(c["cert"])

    def test_no_credentials(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            bench.client_from_kubeconfig(self.cfg({}), pathlib.Path(d))


class Summary(unittest.TestCase):
    def run_rec(self, label, cpu, ok=True):
        ph = {p: {"server_cpu_ms_per_req": cpu, "p95_ms": cpu * 10}
              for p in ("create_seq", "create_par", "get", "patch", "list_json")}
        mem = {"server_rss_kib": 2048, "server_pss_kib": 1024, "tree_pss_kib": 4096}
        return {"label": label, "round": 0, "ok": ok, "boot_ready_s": 2.0,
                "idle": mem, "loaded": mem, "phases": ph}

    def test_deltas_and_failures(self):
        bins = [{"label": "release", "bytes": 100 * 1048576, "text_bytes": None},
                {"label": "slim", "bytes": 80 * 1048576, "text_bytes": None}]
        runs = [self.run_rec("release", 1.0), self.run_rec("slim", 1.2),
                {"label": "slim", "round": 1, "ok": False, "error": "boom"}]
        s = bench.summarize(bins, runs)
        self.assertIn("| binary MiB | 100.000 | 80.000 (-20.0%) |", s)
        self.assertIn("| get CPU ms/req | 1.000 | 1.200 (+20.0%) |", s)
        self.assertNotIn(".text MiB", s)  # no size(1) data -> row omitted
        self.assertNotIn("list_proto", s)  # phase absent everywhere -> row omitted
        self.assertIn("2 ok, 1 failed", s)
        self.assertIn("FAILED slim round 1: boom", s)


if __name__ == "__main__":
    unittest.main()
