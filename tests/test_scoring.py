"""
Tests for DepRisk Scoring
"""
import unittest
from unittest.mock import patch
from deprisk.scoring import score_package
from deprisk.parsers import PackageDependency
from deprisk.cache import Cache

class TestScoring(unittest.TestCase):
    def setUp(self):
        self.cache = Cache(disabled=True)
        self.dep = PackageDependency(
            name="test-pkg",
            raw_name="test-pkg",
            ecosystem="npm",
            specifier="1.0.0",
            resolved_version="1.0.0",
            resolution_source="registry",
            resolution_status="resolved",
            dependency_depth=1
        )
        
    @patch("deprisk.scoring.check_cve")
    @patch("deprisk.scoring.check_staleness")
    @patch("deprisk.scoring.check_typosquat")
    @patch("deprisk.scoring.check_maintainer_change")
    def test_score_package_critical(self, mock_mc, mock_typo, mock_stale, mock_cve):
        mock_cve.return_value = {"status": "detected", "score": 50, "reason": "CRITICAL"}
        mock_stale.return_value = {"status": "detected", "score": 15, "reason": "Stale"}
        mock_typo.return_value = {"status": "detected", "score": 20, "reason": "Typosquat"}
        mock_mc.return_value = {"status": "detected", "score": 15, "reason": "Maintainer changed"}
        
        result = score_package(self.dep, self.cache)
        self.assertEqual(result.risk_score, 100)
        self.assertEqual(result.risk_band, "CRITICAL")
        self.assertIn("VULNERABILITY", result.flags)
        
    @patch("deprisk.scoring.check_cve")
    @patch("deprisk.scoring.check_staleness")
    @patch("deprisk.scoring.check_typosquat")
    @patch("deprisk.scoring.check_maintainer_change")
    def test_score_package_low(self, mock_mc, mock_typo, mock_stale, mock_cve):
        mock_cve.return_value = {"status": "not_detected", "score": 0, "reason": "Safe"}
        mock_stale.return_value = {"status": "not_detected", "score": 0, "reason": "Fresh"}
        mock_typo.return_value = {"status": "not_detected", "score": 0, "reason": "No typo"}
        mock_mc.return_value = {"status": "not_detected", "score": 0, "reason": "Same maintainer"}
        
        result = score_package(self.dep, self.cache)
        self.assertEqual(result.risk_score, 0)
        self.assertEqual(result.risk_band, "LOW")
        self.assertEqual(len(result.flags), 0)
