from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from app import _require_auth


class ApiAuthTests(unittest.TestCase):
    def test_analysis_fails_closed_without_server_token(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(HTTPException) as raised:
                _require_auth("Bearer anything")
        self.assertEqual(raised.exception.status_code, 503)

    def test_rejects_missing_and_incorrect_tokens(self):
        with patch.dict(os.environ, {"SIKIDA_API_TOKEN": "expected-secret"}):
            for supplied in (None, "Bearer wrong", "wrong"):
                with self.subTest(supplied=supplied):
                    with self.assertRaises(HTTPException) as raised:
                        _require_auth(supplied)
                    self.assertEqual(raised.exception.status_code, 401)

    def test_accepts_exact_bearer_token(self):
        with patch.dict(os.environ, {"SIKIDA_API_TOKEN": "expected-secret"}):
            self.assertIsNone(_require_auth("Bearer expected-secret"))

    def test_rejects_non_ascii_authorization_without_internal_error(self):
        with patch.dict(os.environ, {"SIKIDA_API_TOKEN": "expected-secret"}):
            with self.assertRaises(HTTPException) as raised:
                _require_auth("Bearer секрет")
        self.assertEqual(raised.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
