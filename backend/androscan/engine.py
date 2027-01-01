"""Evidence-first APK metadata analysis using Androguard.

This module intentionally does not issue malware verdicts. A manifest permission
or parsed APK property is an observation, not proof of malicious behavior.
"""
from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path
from typing import Any

MAX_APK_BYTES = 50 * 1024 * 1024
MAX_ZIP_ENTRIES = 10_000
MAX_UNCOMPRESSED_BYTES = 250 * 1024 * 1024
MAX_SINGLE_ENTRY_BYTES = 64 * 1024 * 1024
MAX_COMPRESSION_RATIO = 250

SENSITIVE_PERMISSION_NAMES = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.PACKAGE_USAGE_STATS",
}


class ApkRejected(ValueError):
    """Raised when an input is not a bounded Android APK container."""


def validate_apk_container(path: Path) -> dict[str, int]:
    """Validate ZIP structure and resource bounds without extracting entries."""
    if not path.is_file():
        raise ApkRejected("The uploaded APK was not found.")
    size = path.stat().st_size
    if size <= 0 or size > MAX_APK_BYTES:
        raise ApkRejected("APK size must be between 1 byte and 50 MiB.")

    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ZIP_ENTRIES:
                raise ApkRejected("APK contains too many archive entries.")

            names = {entry.filename for entry in entries}
            if "AndroidManifest.xml" not in names:
                raise ApkRejected("AndroidManifest.xml was not found; this is not a valid APK container.")

            total_uncompressed = 0
            for entry in entries:
                if entry.file_size < 0 or entry.compress_size < 0:
                    raise ApkRejected("APK contains invalid archive metadata.")
                if entry.file_size > MAX_SINGLE_ENTRY_BYTES:
                    raise ApkRejected("An APK entry exceeds the allowed uncompressed size.")
                total_uncompressed += entry.file_size
                if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                    raise ApkRejected("APK expands beyond the allowed uncompressed size.")
                if entry.file_size > 0:
                    if entry.compress_size == 0:
                        raise ApkRejected("APK contains an invalid compressed entry.")
                    ratio = entry.file_size / entry.compress_size
                    if ratio > MAX_COMPRESSION_RATIO:
                        raise ApkRejected("APK contains a suspiciously high compression ratio.")

            return {
                "file_size_bytes": size,
                "zip_entries": len(entries),
                "declared_uncompressed_bytes": total_uncompressed,
            }
    except zipfile.BadZipFile as exc:
        raise ApkRejected("The file is not a readable APK/ZIP archive.") from exc


def _safe_call(obj: Any, method_name: str, default: Any = None) -> Any:
    method = getattr(obj, method_name, None)
    if not callable(method):
        return default
    try:
        value = method()
        return default if value is None else value
    except Exception:
        return default


def _safe_count(obj: Any, method_name: str) -> int | None:
    values = _safe_call(obj, method_name, None)
    if values is None:
        return None
    try:
        return len(values)
    except TypeError:
        return None


def _clean_text(value: Any, limit: int = 200) -> str | None:
    if value is None:
        return None
    result = re.sub(r"[\x00-\x1f\x7f]", "", str(value)).strip()
    return result[:limit] or None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def analyze_apk_file(path: Path) -> dict[str, Any]:
    """Run Androguard parsing and return normalized, non-verdict metadata."""
    container = validate_apk_container(path)

    try:
        from androguard.misc import AnalyzeAPK
    except ImportError as exc:
        raise RuntimeError("Androguard is not installed in this analysis service.") from exc

    try:
        apk, dex_files, _analysis = AnalyzeAPK(str(path))
    except Exception as exc:
        raise ApkRejected("Androguard could not parse this APK. The file may be malformed or unsupported.") from exc

    if apk is None:
        raise ApkRejected("Androguard did not return an APK manifest.")

    permissions = sorted(set(_safe_call(apk, "get_permissions", []) or []))
    permissions = [str(permission)[:200] for permission in permissions[:500]]
    sensitive_permissions = [
        permission for permission in permissions
        if permission in SENSITIVE_PERMISSION_NAMES
    ]

    dex_list = list(dex_files or [])
    class_count = 0
    method_count = 0
    class_count_available = True
    method_count_available = True
    for dex in dex_list:
        classes = _safe_count(dex, "get_classes")
        methods = _safe_count(dex, "get_methods")
        if classes is None:
            class_count_available = False
        else:
            class_count += classes
        if methods is None:
            method_count_available = False
        else:
            method_count += methods

    findings = [
        {
            "id": f"manifest-permission-{index + 1}",
            "engine": "androguard",
            "rule_id": "MANIFEST_PERMISSION_REVIEW",
            "severity": "review",
            "confidence": "informational",
            "title": "Manifest declares a sensitive permission",
            "evidence": [f"Declared permission: {permission}"],
            "limitations": [
                "A declared permission does not prove the app uses it.",
                "A permission by itself is not evidence of malware."
            ],
        }
        for index, permission in enumerate(sensitive_permissions[:100])
    ]

    return {
        "schema_version": "1.0",
        "artifact": {
            "file_name": path.name[:128],
            "size_bytes": container["file_size_bytes"],
            "sha256": _sha256(path),
        },
        "analysis": {
            "status": "completed",
            "scope": "static_apk_metadata",
            "overall_assessment": "metadata_only",
            "verdict": "not_assessed",
        },
        "engine": {"name": "Androguard", "status": "completed"},
        "application": {
            "package_name": _clean_text(_safe_call(apk, "get_package", None), 255),
            "app_name": _clean_text(_safe_call(apk, "get_app_name", None), 200),
            "version_name": _clean_text(_safe_call(apk, "get_androidversion_name", None), 100),
            "version_code": _clean_text(_safe_call(apk, "get_androidversion_code", None), 100),
            "min_sdk": _clean_text(_safe_call(apk, "get_min_sdk_version", None), 30),
            "target_sdk": _clean_text(_safe_call(apk, "get_target_sdk_version", None), 30),
            "permissions": permissions,
            "component_counts": {
                "activities": _safe_count(apk, "get_activities"),
                "services": _safe_count(apk, "get_services"),
                "receivers": _safe_count(apk, "get_receivers"),
                "providers": _safe_count(apk, "get_providers"),
            },
            "dex": {
                "files": len(dex_list),
                "classes": class_count if class_count_available else None,
                "methods": method_count if method_count_available else None,
            },
        },
        "findings": findings,
        "limitations": [
            "This is static metadata parsing, not a complete malware scan.",
            "No YARA rules, reputation feeds, dynamic behavior, or runtime telemetry were checked.",
            "No known indicators from this engine must not be interpreted as proof that the APK is safe.",
            "Permission declarations are review signals, not proof of malicious behavior.",
        ],
        "container": container,
    }
