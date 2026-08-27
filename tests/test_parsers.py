"""
Tests for DepRisk Parsers
"""
import unittest
from unittest.mock import mock_open, patch
from deprisk.parsers import npm_semver_to_pep440, parse_requirements_txt

class TestParsers(unittest.TestCase):
    def test_npm_semver_to_pep440(self):
        self.assertEqual(npm_semver_to_pep440("^1.2.3"), ">=1.2.3, <2.0.0")
        self.assertEqual(npm_semver_to_pep440("~1.2.3"), ">=1.2.3, <1.3.0")

    @patch("builtins.open", new_callable=mock_open, read_data="requests==2.28.1\nurllib3>=1.26.0\n")
    def test_parse_requirements_txt(self, mock_file):
        deps = parse_requirements_txt("requirements.txt")
        self.assertEqual(len(deps), 2)
        self.assertEqual(deps[0].name, "requests")
        self.assertEqual(deps[0].resolved_version, "2.28.1")
        self.assertEqual(deps[1].name, "urllib3")
        self.assertIsNone(deps[1].resolved_version)
