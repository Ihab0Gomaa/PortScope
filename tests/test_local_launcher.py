"""Tests for the per-user PortScope launcher configuration and startup flow."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from run_local import configure_local_environment, _is_port_scope_running


class LocalLauncherTests(unittest.TestCase):
    def test_launcher_creates_persistent_data_directories_and_secret(self):
        with tempfile.TemporaryDirectory(prefix="portscope-launcher-") as temporary_root:
            environment = {"LOCALAPPDATA": temporary_root}

            root = configure_local_environment(environment)

            self.assertEqual(Path(temporary_root) / "PortScope", root)
            self.assertTrue((root / "data").is_dir())
            self.assertTrue((root / "uploads").is_dir())
            self.assertTrue((root / "logs").is_dir())
            self.assertTrue((root / "secret.key").is_file())
            self.assertTrue(environment["SECRET_KEY"])
            self.assertEqual(
                str(root / "data" / "portscope.db"),
                environment["PORTSCOPE_DATABASE_PATH"],
            )
            self.assertEqual(str(root / "uploads"), environment["PORTSCOPE_UPLOAD_FOLDER"])
            self.assertEqual(str(root / "logs"), environment["PORTSCOPE_LOG_DIR"])
            self.assertEqual("0", environment["FLASK_DEBUG"])

    def test_launcher_reuses_the_same_secret_across_starts(self):
        with tempfile.TemporaryDirectory(prefix="portscope-launcher-secret-") as temporary_root:
            first_environment = {"LOCALAPPDATA": temporary_root}
            second_environment = {"LOCALAPPDATA": temporary_root}

            configure_local_environment(first_environment)
            configure_local_environment(second_environment)

            self.assertEqual(
                first_environment["SECRET_KEY"],
                second_environment["SECRET_KEY"],
            )


    def test_launcher_preserves_existing_workspace_database_and_imported_files(self):
        with tempfile.TemporaryDirectory(prefix="portscope-launcher-persistence-") as temporary_root:
            first_environment = {"LOCALAPPDATA": temporary_root}
            root = configure_local_environment(first_environment)
            database_path = Path(first_environment["PORTSCOPE_DATABASE_PATH"])
            uploaded_xml = root / "uploads" / "existing-scan.xml"
            database_path.write_bytes(b"existing database contents")
            uploaded_xml.write_text("<nmaprun />", encoding="utf-8")

            second_environment = {"LOCALAPPDATA": temporary_root}
            second_root = configure_local_environment(second_environment)

            self.assertEqual(root, second_root)
            self.assertEqual(b"existing database contents", database_path.read_bytes())
            self.assertEqual("<nmaprun />", uploaded_xml.read_text(encoding="utf-8"))
            self.assertEqual(str(database_path), second_environment["PORTSCOPE_DATABASE_PATH"])

    def test_launcher_overrides_temporary_paths_with_persistent_paths(self):
        with tempfile.TemporaryDirectory(prefix="portscope-launcher-paths-") as temporary_root:
            environment = {
                "LOCALAPPDATA": temporary_root,
                "PORTSCOPE_DATABASE_PATH": "C:/temp/temporary.db",
                "PORTSCOPE_UPLOAD_FOLDER": "C:/temp/uploads",
                "PORTSCOPE_LOG_DIR": "C:/temp/logs",
            }

            root = configure_local_environment(environment)

            self.assertEqual(
                str(root / "data" / "portscope.db"),
                environment["PORTSCOPE_DATABASE_PATH"],
            )
            self.assertEqual(str(root / "uploads"), environment["PORTSCOPE_UPLOAD_FOLDER"])
            self.assertEqual(str(root / "logs"), environment["PORTSCOPE_LOG_DIR"])

    def test_launcher_recognizes_an_existing_portscope_instance(self):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b'<meta name="description" content="PortScope - local app">'

        with patch("run_local.urllib.request.urlopen") as open_url:
            open_url.return_value.__enter__.return_value = response
            self.assertTrue(_is_port_scope_running("http://127.0.0.1:5050"))

    def test_launcher_does_not_mistake_another_local_app_for_portscope(self):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b"<title>Another local application</title>"

        with patch("run_local.urllib.request.urlopen") as open_url:
            open_url.return_value.__enter__.return_value = response
            self.assertFalse(_is_port_scope_running("http://127.0.0.1:5050"))


if __name__ == "__main__":
    unittest.main()
