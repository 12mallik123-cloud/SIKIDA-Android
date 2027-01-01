from __future__ import annotations

import os
import unittest
from pathlib import Path

from app import analyze_in_isolated_process


class RealAndroguardIntegrationTests(unittest.TestCase):
    def test_official_androguard_fixture_is_parsed_by_the_pinned_engine(self):
        fixture = os.environ.get("SIKIDA_TEST_APK")
        if not fixture:
            self.skipTest("CI did not provide the pinned benign APK fixture.")

        result = analyze_in_isolated_process(Path(fixture))
        self.assertEqual(result["engine"]["name"], "Androguard")
        self.assertEqual(result["engine"]["status"], "completed")
        self.assertEqual(result["analysis"]["overall_assessment"], "metadata_only")
        self.assertEqual(result["analysis"]["verdict"], "not_assessed")
        self.assertTrue(result["application"]["package_name"])
        self.assertGreaterEqual(result["application"]["dex"]["files"], 1)
        self.assertEqual(len(result["artifact"]["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
