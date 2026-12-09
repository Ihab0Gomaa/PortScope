"""Tests for the per-user PortScope launcher configuration."""

import tempfile
import unittest
from pathlib import Path

from run_local import configure_local_environment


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


if __name__ == "__main__":
    unittest.main()
