"""
Tests for DepRisk Checks
"""
import unittest
from deprisk.checks.typosquat import check_typosquat

class TestChecks(unittest.TestCase):
    def test_typosquat_exact_match(self):
        res = check_typosquat("pypi", "requests")
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["status"], "not_detected")
        
    def test_typosquat_typo(self):
        res = check_typosquat("pypi", "requsts")
        self.assertEqual(res["score"], 20)
        self.assertEqual(res["status"], "detected")
        
    def test_typosquat_safe(self):
        res = check_typosquat("pypi", "some-unrelated-pkg")
        self.assertEqual(res["score"], 0)
        self.assertEqual(res["status"], "not_detected")
