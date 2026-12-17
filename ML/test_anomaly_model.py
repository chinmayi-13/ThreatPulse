import unittest

from anomaly_model import aggregate_logs, analyze, synthetic_baseline, train_model


class AnomalyTests(unittest.TestCase):
    def test_aggregation_and_website_isolation(self):
        base = {"website_id": 2, "source_ip": "192.0.2.1",
                "timestamp": "2026-12-17T12:00:05+00:00",
                "endpoint": "/login", "status_code": 401}
        logs = [base, dict(base, endpoint="/courses?q=math", status_code=200),
                dict(base, website_id=4), dict(base, source_ip="192.0.2.2"),
                dict(base, timestamp="2026-12-17T12:01:00+00:00")]
        windows = aggregate_logs(logs)
        self.assertEqual(len(windows), 4)
        first = windows[0]
        self.assertEqual(first["requests"], 2)
        self.assertEqual(first["failed_logins"], 1)
        self.assertEqual(first["unique_endpoints"], 2)
        self.assertEqual(first["error_rate"], 0.5)

    def test_predictions(self):
        model = train_model(synthetic_baseline())
        normal = {"requests": 12, "failed_logins": 0,
                  "unique_endpoints": 4, "error_rate": 0.0}
        unusual = {"requests": 110, "failed_logins": 45,
                   "unique_endpoints": 1, "error_rate": 0.95}
        normal_result, unusual_result = analyze(model, [normal, unusual])
        self.assertFalse(normal_result["anomalous"])
        self.assertTrue(unusual_result["anomalous"])
        self.assertGreaterEqual(normal_result["anomaly_score"], 0)
        self.assertLess(unusual_result["anomaly_score"], 0)
        self.assertEqual(analyze(model, []), [])

    def test_small_baseline(self):
        with self.assertRaises(ValueError):
            train_model([])


if __name__ == "__main__":
    unittest.main()
