"""Tests for fail-closed scan-scope validation and the live-scan route."""

import os
import unittest
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

from flask import Flask
from app.routes import run_scan as run_scan_routes
from app.utils.scan_scope import (
    ScanScopeError,
    configured_authorized_networks,
    live_scanning_enabled,
    validate_scan_target,
)


class ScanScopeValidationTests(unittest.TestCase):
    def test_live_scanning_is_disabled_when_setting_is_absent(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(live_scanning_enabled())

    def test_live_scanning_requires_an_explicit_truthy_setting(self):
        for value in ("1", "true", "YES", "on"):
            with self.subTest(value=value), patch.dict(os.environ, {"PORTSCOPE_LIVE_SCANNING": value}):
                self.assertTrue(live_scanning_enabled())

        with patch.dict(os.environ, {"PORTSCOPE_LIVE_SCANNING": "false"}):
            self.assertFalse(live_scanning_enabled())

    def test_accepts_a_single_host_inside_the_configured_lab_scope(self):
        target = validate_scan_target(
            "192.168.56.12",
            authorized_cidrs="192.168.56.0/24",
        )
        self.assertEqual("192.168.56.12/32", target)

    def test_accepts_a_narrow_subnet_inside_the_configured_lab_scope(self):
        target = validate_scan_target(
            "192.168.56.0/25",
            authorized_cidrs="192.168.56.0/24",
        )
        self.assertEqual("192.168.56.0/25", target)

    def test_rejects_targets_outside_the_configured_lab_scope(self):
        with self.assertRaises(ScanScopeError):
            validate_scan_target("192.168.57.10", "192.168.56.0/24")

    def test_rejects_public_and_non_rfc1918_targets(self):
        with self.assertRaises(ScanScopeError):
            validate_scan_target("8.8.8.8", "192.168.56.0/24")

    def test_rejects_targets_larger_than_256_addresses(self):
        with self.assertRaises(ScanScopeError):
            validate_scan_target("10.0.0.0/23", "10.0.0.0/24")

    def test_requires_a_configured_allowlist(self):
        with self.assertRaises(ScanScopeError):
            configured_authorized_networks("")


class LiveScanRouteTests(unittest.TestCase):
    def setUp(self):
        app = Flask(__name__)
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        app.register_blueprint(run_scan_routes.bp)
        self.client = app.test_client()

    def _post_scan(self, **form_values):
        data = {
            "category": "Inventory Management",
            "target": "192.168.56.10",
            "authorized": "yes",
        }
        data.update(form_values)
        return self.client.post("/run_scan", data=data)

    def test_disabled_live_scanning_never_starts_a_worker(self):
        settings = {
            "PORTSCOPE_LIVE_SCANNING": "false",
            "PORTSCOPE_AUTHORIZED_CIDRS": "192.168.56.0/24",
        }
        with patch.dict(os.environ, settings):
            with patch("app.routes.run_scan.Thread") as thread:
                response = self._post_scan()

        self.assertEqual(403, response.status_code)
        thread.assert_not_called()

    def test_route_requires_explicit_authorization_confirmation(self):
        settings = {
            "PORTSCOPE_LIVE_SCANNING": "true",
            "PORTSCOPE_AUTHORIZED_CIDRS": "192.168.56.0/24",
        }
        with patch.dict(os.environ, settings):
            with patch("app.routes.run_scan.Thread") as thread:
                response = self._post_scan(authorized="no")

        self.assertEqual(403, response.status_code)
        thread.assert_not_called()

    def test_route_rejects_target_outside_allowlist_before_starting_worker(self):
        settings = {
            "PORTSCOPE_LIVE_SCANNING": "true",
            "PORTSCOPE_AUTHORIZED_CIDRS": "192.168.56.0/24",
        }
        with patch.dict(os.environ, settings):
            with patch("app.routes.run_scan.Thread") as thread:
                response = self._post_scan(target="192.168.57.10")

        self.assertEqual(400, response.status_code)
        thread.assert_not_called()

    def test_validated_request_starts_only_the_mocked_worker(self):
        settings = {
            "PORTSCOPE_LIVE_SCANNING": "true",
            "PORTSCOPE_AUTHORIZED_CIDRS": "192.168.56.0/24",
        }
        with patch.dict(os.environ, settings):
            with patch("app.routes.run_scan.Thread") as thread:
                with patch("app.routes.run_scan.Path.mkdir"):
                    with patch("app.routes.run_scan.Path.touch"):
                        response = self._post_scan()

        self.assertEqual(202, response.status_code)
        self.assertTrue(response.get_json()["log"].startswith("log_Inventory_Management_"))
        thread.assert_called_once()
        thread.return_value.start.assert_called_once()

    def test_progress_route_rejects_non_log_filenames(self):
        response = self.client.get("/scan_progress/not-a-log.xml")
        self.assertEqual(400, response.status_code)

    def test_progress_route_returns_404_for_unknown_generated_log(self):
        response = self.client.get("/scan_progress/log_missing_20000101-000000.txt")
        self.assertEqual(404, response.status_code)


if __name__ == "__main__":
    unittest.main()
