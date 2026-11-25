"""Tests du rapport et du cache : python -m unittest"""
import json
import os
import tempfile
import unittest
from unittest import mock
import leak
from batch import audit_accounts, statistics
from patterns import load_common
from report import build_report, recommendations, write_html, write_json

SECRET = "Secret#Pass99"


def make_report(accounts):
    res = audit_accounts(accounts, load_common())
    return build_report(res, statistics(res), 0)


class TestReport(unittest.TestCase):
    def test_json_has_no_password(self):
        report = make_report([("a", SECRET)])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            write_json(report, path)
            with open(path, encoding="utf-8") as f:
                content = f.read()
        self.assertNotIn(SECRET, content)
        self.assertEqual(json.loads(content)["accounts"][0]["masked"], "S" + "*" * 12)

    def test_html_escapes_username(self):
        report = make_report([("<script>alert(1)</script>", SECRET)])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.html")
            write_html(report, path)
            with open(path, encoding="utf-8") as f:
                content = f.read()
        self.assertNotIn("<script>alert(1)</script>", content)
        self.assertNotIn(SECRET, content)

    def test_recommendations(self):
        report = make_report([("a", "123456"), ("b", "123456")])
        recs = " ".join(report["accounts"][0]["recommendations"])
        self.assertIn("différent par compte", recs)
        self.assertIn("Allonger", recs)

    def test_report_sorted_weakest_first(self):
        report = make_report([("fort", "k9#Lm2vQx7!pZ4w"), ("faible", "123456")])
        self.assertEqual(report["accounts"][0]["user"], "faible")

    def test_strong_password_no_action(self):
        res = audit_accounts([("a", "k9#Lm2vQx7!pZ4w")], load_common())
        self.assertEqual(recommendations(res[0]), ["Aucune action nécessaire."])


class TestCache(unittest.TestCase):
    def setUp(self):
        leak._cache.clear()
        leak.MIN_INTERVAL = 0

    def test_second_call_uses_cache(self):
        prefix, suffix = leak.split_hash("password")
        fake = mock.Mock(text=f"{suffix}:99\n", raise_for_status=lambda: None)
        with mock.patch("leak.requests.get", return_value=fake) as get:
            self.assertEqual(leak.check_leak("password"), 99)
            self.assertEqual(leak.check_leak("password"), 99)
        self.assertEqual(get.call_count, 1)

    def test_network_error_returns_none(self):
        with mock.patch("leak.requests.get",
                        side_effect=leak.requests.ConnectionError):
            self.assertIsNone(leak.check_leak("password"))
        self.assertEqual(leak._cache, {})


if __name__ == "__main__":
    unittest.main()
