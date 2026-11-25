"""Tests de l'audit en lot : python -m unittest"""
import os
import tempfile
import unittest
from batch import read_accounts, find_reused, audit_accounts, statistics
from patterns import load_common


class TestBatch(unittest.TestCase):
    def test_read_skips_bad_lines(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False,
                                         encoding="utf-8") as f:
            f.write("a;pw1\n\nmauvaise_ligne\nb;pw2\n")
        accounts, skipped = read_accounts(f.name)
        os.remove(f.name)
        self.assertEqual(accounts, [("a", "pw1"), ("b", "pw2")])
        self.assertEqual(skipped, 1)

    def test_missing_file(self):
        with self.assertRaises(ValueError):
            read_accounts("introuvable.csv")

    def test_reuse(self):
        reused = find_reused([("a", "x"), ("b", "x"), ("c", "y")])
        self.assertEqual(reused, {"a": ["b"], "b": ["a"]})

    def test_results_have_no_password(self):
        res = audit_accounts([("a", "Secret#Pass99")], load_common())
        self.assertNotIn("Secret#Pass99", str(res))

    def test_stats(self):
        res = audit_accounts([("a", "123456"), ("b", "123456")], load_common())
        s = statistics(res)
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["reused"], 2)


if __name__ == "__main__":
    unittest.main()
