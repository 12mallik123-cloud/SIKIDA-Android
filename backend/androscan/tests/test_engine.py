from __future__ import annotations

import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from engine import ApkRejected, analyze_apk_file, validate_apk_container


def make_apk(path: Path) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", b"binary-manifest-placeholder")
        archive.writestr("classes.dex", b"dex-placeholder")


class FakeApk:
    def get_package(self):
        return "com.example.test"

    def get_app_name(self):
        return "Example Test"

    def get_androidversion_name(self):
        return "1.2.3"

    def get_androidversion_code(self):
        return "12"

    def get_min_sdk_version(self):
        return "26"

    def get_target_sdk_version(self):
        return "35"

    def get_permissions(self):
        return [
            "android.permission.INTERNET",
            "android.permission.READ_SMS",
            "android.permission.READ_SMS",
        ]

    def get_activities(self):
        return ["MainActivity"]

    def get_services(self):
        return []

    def get_receivers(self):
        return ["BootReceiver"]

    def get_providers(self):
        return []


class FakeDex:
    def get_classes(self):
        return ["Lcom/example/Main;"]

    def get_methods(self):
        return ["onCreate"]


class EngineTests(unittest.TestCase):
    def test_rejects_zip_without_android_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "not-an-apk.apk"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("notes.txt", "not an APK")
            with self.assertRaises(ApkRejected):
                validate_apk_container(path)

    def test_rejects_non_zip_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "invalid.apk"
            path.write_bytes(b"not a zip")
            with self.assertRaises(ApkRejected):
                validate_apk_container(path)

    def test_androguard_result_is_metadata_only_and_permissions_are_not_verdicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.apk"
            make_apk(path)

            fake_package = types.ModuleType("androguard")
            fake_misc = types.ModuleType("androguard.misc")
            fake_misc.AnalyzeAPK = lambda _path: (FakeApk(), [FakeDex()], object())
            fake_package.misc = fake_misc

            with patch.dict(sys.modules, {
                "androguard": fake_package,
                "androguard.misc": fake_misc,
            }):
                result = analyze_apk_file(path)

            self.assertEqual(result["analysis"]["overall_assessment"], "metadata_only")
            self.assertEqual(result["analysis"]["verdict"], "not_assessed")
            self.assertEqual(result["application"]["package_name"], "com.example.test")
            self.assertEqual(result["application"]["permissions"].count("android.permission.READ_SMS"), 1)
            self.assertEqual(len(result["findings"]), 1)
            self.assertIn("not evidence of malware", result["findings"][0]["limitations"][1])
            self.assertEqual(result["application"]["dex"]["classes"], 1)
            self.assertEqual(len(result["artifact"]["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
