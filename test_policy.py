"""Tests de la politique : python -m unittest"""
import unittest
from policy import check_policy, validate_policy

POLICY = {"min_length": 12, "require_lower": True, "require_upper": True,
          "require_digit": True, "require_symbol": True,
          "forbidden_words": ["password"], "forbid_username": True,
          "forbid_leaked": True}


class TestPolicy(unittest.TestCase):
    def test_compliant(self):
        self.assertEqual(check_policy("k9#Lm2vQx7!pZ4w", POLICY), [])

    def test_too_short(self):
        self.assertTrue(check_policy("Ab1!", POLICY))

    def test_forbidden_word(self):
        v = check_policy("MyPassword#2026x", POLICY)
        self.assertTrue(any("interdit" in x for x in v))

    def test_username(self):
        v = check_policy("Mariam#Secure99!", POLICY, username="mariam")
        self.assertTrue(any("identifiant" in x for x in v))

    def test_leaked(self):
        v = check_policy("k9#Lm2vQx7!pZ4w", POLICY, leak_count=5)
        self.assertEqual(len(v), 1)

    def test_offline_no_leak_rule(self):
        self.assertEqual(check_policy("k9#Lm2vQx7!pZ4w", POLICY, leak_count=None), [])

    def test_invalid_policy_types(self):
        with self.assertRaises(ValueError):
            validate_policy({"min_length": "douze"})
        with self.assertRaises(ValueError):
            validate_policy({"require_digit": "oui"})
        with self.assertRaises(ValueError):
            validate_policy({"forbidden_words": "password"})


if __name__ == "__main__":
    unittest.main()
