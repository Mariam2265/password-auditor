"""Tests unitaires : python -m unittest"""
import unittest
from patterns import (load_common, has_sequence, has_keyboard_run,
                      has_repeat, is_common)
from score import evaluate, entropy
from leak import split_hash, count_in_response

COMMON = load_common()


class TestPatterns(unittest.TestCase):
    def test_sequence(self):
        self.assertTrue(has_sequence("xx1234"))
        self.assertFalse(has_sequence("a8k2"))

    def test_keyboard(self):
        self.assertTrue(has_keyboard_run("monazerty"))

    def test_repeat(self):
        self.assertTrue(has_repeat("baaaad"))

    def test_leet(self):
        self.assertTrue(is_common("P@ssw0rd", COMMON))


class TestScore(unittest.TestCase):
    def test_weak_vs_strong(self):
        weak = evaluate("123456", COMMON)["score"]
        strong = evaluate("k9#Lm2$vQx7!pZ4w", COMMON)["score"]
        self.assertLess(weak, 20)
        self.assertGreater(strong, 80)

    def test_entropy(self):
        self.assertAlmostEqual(entropy("abcd"), 4 * 4.7004, places=2)


class TestLeak(unittest.TestCase):
    def test_hash_split(self):  # SHA-1("password") connu
        prefix, suffix = split_hash("password")
        self.assertEqual(prefix, "5BAA6")
        self.assertEqual(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8")

    def test_parse(self):
        text = "AAA:3\nBBB:42\n"
        self.assertEqual(count_in_response(text, "BBB"), 42)
        self.assertEqual(count_in_response(text, "ZZZ"), 0)


if __name__ == "__main__":
    unittest.main()