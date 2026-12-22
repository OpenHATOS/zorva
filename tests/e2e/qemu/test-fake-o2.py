#!/usr/bin/env python3
"""Exercise the minimal OpenObserve fixture without launching a guest."""

import importlib.util
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("fake_o2", Path(__file__).with_name("fake-o2.py"))
fake_o2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake_o2)


class FakeO2Tests(unittest.TestCase):
    def setUp(self):
        fake_o2.STATE["metrics"].clear()
        fake_o2.STATE["logs"].clear()
        fake_o2.STATE["browser"].clear()

    def test_device_id_matches_quoted_and_unquoted_sql(self):
        unquoted = 'SELECT _timestamp, value FROM "system_cpu_utilization" WHERE zorva_device_id = \'dev-1\' LIMIT 1'
        quoted = 'SELECT * FROM "device_logs" WHERE "zorva_device_id" = \'dev-2\' AND body LIKE \'%zorva-e2e-marker%\''
        self.assertEqual(fake_o2.device_id(unquoted), "dev-1")
        self.assertEqual(fake_o2.device_id(quoted), "dev-2")

    def test_metrics_and_log_search_require_ingested_data(self):
        metric_req = {
            "query": {
                "sql": 'SELECT _timestamp, value FROM "system_cpu_utilization" WHERE zorva_device_id = \'dev-1\' LIMIT 1'
            }
        }
        log_req = {
            "query": {
                "sql": 'SELECT * FROM "device_logs" WHERE "zorva_device_id" = \'dev-1\' AND body LIKE \'%zorva-e2e-marker%\''
            }
        }
        self.assertEqual(fake_o2.search(metric_req)["total"], 0)
        self.assertEqual(fake_o2.search(log_req)["total"], 0)

        fake_o2.STATE["metrics"].append(b"otlp-metric-bytes")
        fake_o2.STATE["logs"].append(b"otlp-zorva-e2e-marker-bytes")

        metric_res = fake_o2.search(metric_req)
        self.assertEqual(metric_res["total"], 1)
        self.assertEqual(metric_res["hits"][0]["value"], 0.25)

        log_res = fake_o2.search(log_req)
        self.assertEqual(log_res["total"], 1)
        self.assertEqual(log_res["hits"][0]["body"], "zorva-e2e-marker")
        self.assertEqual(log_res["hits"][0]["zorva_device_id"], "dev-1")


if __name__ == "__main__":
    unittest.main()
