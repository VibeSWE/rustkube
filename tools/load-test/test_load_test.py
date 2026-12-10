#!/usr/bin/env python3
"""Unit tests for the load-test statistics (stdlib unittest, no server)."""
from __future__ import annotations

import importlib.util
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("load_test", HERE / "load_test.py")
assert _spec is not None and _spec.loader is not None
lt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lt)


class PercentileTests(unittest.TestCase):
    def test_nearest_rank(self) -> None:
        values = [float(i) for i in range(1, 101)]
        self.assertEqual(lt.percentile(values, 0.50), 50.0)
        self.assertEqual(lt.percentile(values, 0.95), 95.0)
        self.assertEqual(lt.percentile(values, 0.99), 99.0)
        self.assertEqual(lt.percentile(values, 1.0), 100.0)

    def test_empty(self) -> None:
        self.assertEqual(lt.percentile([], 0.99), 0.0)
        self.assertEqual(lt.latency_summary([])["count"], 0)

    def test_summary_is_milliseconds(self) -> None:
        s = lt.latency_summary([0.001, 0.002, 0.003])
        self.assertEqual(s["count"], 3)
        self.assertAlmostEqual(s["p50"], 2.0, places=3)
        self.assertAlmostEqual(s["max"], 3.0, places=3)


class SamplesTests(unittest.TestCase):
    def test_errors_and_status_codes(self) -> None:
        s = lt.Samples()
        s.record("create", 0.01, 201)
        s.record("create", 0.02, 500)
        s.record("get", 0.0, None)
        snap = s.snapshot()
        self.assertEqual(snap["ops"], 3)
        self.assertEqual(snap["errors"], 2)
        self.assertAlmostEqual(snap["error_rate"], 2 / 3, places=6)
        self.assertEqual(snap["status_codes"], {"201": 1, "500": 1})
        self.assertEqual(snap["per_verb"]["create"]["count"], 2)
        self.assertEqual(snap["per_verb"]["get"]["count"], 1)


if __name__ == "__main__":
    unittest.main()
