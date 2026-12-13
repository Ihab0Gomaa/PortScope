"""End-to-end smoke test for startup and XML import over local HTTP."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ApplicationHttpIntegrationTests(unittest.TestCase):
    def test_app_starts_outside_project_directory_and_imports_xml_over_http(self):
        project_root = Path(__file__).resolve().parents[1]
        smoke_runner = project_root / "tests" / "support" / "app_smoke_runner.py"
        fixture = project_root / "app" / "static" / "sample_nmap.xml"

        with tempfile.TemporaryDirectory(prefix="portscope-smoke-") as temporary_root:
            temp_root = Path(temporary_root)
            working_directory = temp_root / "different-working-directory"
            database_path = temp_root / "isolated" / "portscope-smoke.db"
            upload_folder = temp_root / "uploads"
            log_folder = temp_root / "logs"
            working_directory.mkdir()
            database_path.parent.mkdir()

            environment = os.environ.copy()
            environment.update(
                {
                    "SECRET_KEY": "portscope-integration-test-only-secret",
                    "PORTSCOPE_DATABASE_PATH": str(database_path),
                    "PORTSCOPE_UPLOAD_FOLDER": str(upload_folder),
                    "PORTSCOPE_LOG_DIR": str(log_folder),
                    "FLASK_DEBUG": "0",
                    "PYTHONPATH": str(project_root)
                    + os.pathsep
                    + environment.get("PYTHONPATH", ""),
                }
            )

            result = subprocess.run(
                [sys.executable, str(smoke_runner), str(fixture)],
                cwd=working_directory,
                env=environment,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )

            self.assertEqual(
                0,
                result.returncode,
                msg=(
                    "PortScope HTTP integration smoke test failed.\n"
                    f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
                ),
            )
            summary_line = next(
                (line for line in result.stdout.splitlines() if line.startswith("PORTSCOPE_SMOKE_OK ")),
                None,
            )
            self.assertIsNotNone(summary_line, result.stdout)
            summary = json.loads(summary_line.removeprefix("PORTSCOPE_SMOKE_OK "))
            self.assertEqual(200, summary["homepage_http"])
            self.assertEqual(0, summary["initial_scan_sessions"])
            self.assertEqual(0, summary["initial_scan_results"])
            self.assertEqual(0, summary["initial_upload_records"])
            self.assertEqual(0, summary["initial_upload_files"])
            self.assertEqual(200, summary["stylesheet_http"])
            self.assertEqual("text/css", summary["stylesheet_content_type"])
            self.assertEqual(200, summary["studio_stylesheet_http"])
            self.assertEqual("text/css", summary["studio_stylesheet_content_type"])
            self.assertEqual(200, summary["control_room_stylesheet_http"])
            self.assertEqual("text/css", summary["control_room_stylesheet_content_type"])
            self.assertEqual(0, summary["duplicate_html_ids"])
            self.assertEqual(404, summary["excluded_routes_http"])
            self.assertEqual(302, summary["upload_http"])
            self.assertEqual(200, summary["detail_http"])
            self.assertEqual(3, summary["imported_result_rows"])
            print(result.stdout.strip())
            self.assertTrue(database_path.is_file())
            self.assertTrue(upload_folder.is_dir())
            self.assertFalse((working_directory / "nmap_results.db").exists())


if __name__ == "__main__":
    unittest.main()
