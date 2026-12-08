"""Tests the graceful fallback when the optional WeasyPrint native runtime is missing."""

import builtins
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

from flask import Flask
from app.routes import scans


class PdfExportDependencyTests(unittest.TestCase):
    def test_missing_native_runtime_returns_clear_service_unavailable_response(self):
        app = Flask(__name__)
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        app.register_blueprint(scans.bp)
        client = app.test_client()

        original_import = builtins.__import__

        def import_without_weasyprint(name, *args, **kwargs):
            if name == "weasyprint":
                raise OSError("simulated missing Pango runtime")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=import_without_weasyprint):
            response = client.get("/export/1.pdf")

        self.assertEqual(503, response.status_code)
        self.assertIn("Pango runtime", response.get_data(as_text=True))
        self.assertEqual("text/plain", response.mimetype)


if __name__ == "__main__":
    unittest.main()
