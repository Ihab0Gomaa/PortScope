"""Tests for the per-user PortScope launcher configuration and startup flow."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

from run_local import (
    configure_local_environment,
    remove_previous_optional_sample_import,
    _is_port_scope_running,
)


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

    def _create_sample_cleanup_database(self, database_path, sample_path, genuine_path):
        sample_path.write_bytes(b"<nmaprun><host><address addr='192.0.2.10'/></host></nmaprun>")
        genuine_path.write_bytes(b"<nmaprun><host><address addr='198.51.100.20'/></host></nmaprun>")

        with closing(sqlite3.connect(database_path)) as connection:
            connection.executescript(
                """
                CREATE TABLE scan_sessions (
                    id INTEGER PRIMARY KEY,
                    xml_path TEXT
                );
                CREATE TABLE scan_results (
                    id INTEGER PRIMARY KEY,
                    session_id INTEGER
                );
                CREATE TABLE tags (
                    id INTEGER PRIMARY KEY,
                    session_id INTEGER
                );
                CREATE TABLE uploads (
                    id INTEGER PRIMARY KEY,
                    session_id INTEGER
                );
                CREATE TABLE global_tags (
                    ip TEXT PRIMARY KEY,
                    device_tag TEXT
                );
                """
            )
            connection.executemany(
                "INSERT INTO scan_sessions (id, xml_path) VALUES (?, ?)",
                [(1, str(sample_path)), (2, str(genuine_path))],
            )
            for table in ("scan_results", "tags", "uploads"):
                connection.executemany(
                    f"INSERT INTO {table} (id, session_id) VALUES (?, ?)",
                    [(1, 1), (2, 2)],
                )
            connection.execute(
                "INSERT INTO global_tags (ip, device_tag) VALUES (?, ?)",
                ("198.51.100.20", "My device"),
            )
            connection.commit()

    def test_one_time_cleanup_removes_only_exact_bundled_sample_import(self):
        with tempfile.TemporaryDirectory(prefix="portscope-sample-cleanup-") as temporary_root:
            root = Path(temporary_root)
            database_path = root / "portscope.db"
            sample_path = root / "sample-saved.xml"
            genuine_path = root / "my-real-scan.xml"
            marker_path = root / "data" / ".optional-sample-cleanup-v1"
            self._create_sample_cleanup_database(database_path, sample_path, genuine_path)

            removed = remove_previous_optional_sample_import(
                database_path,
                sample_path,
                marker_path,
            )

            self.assertEqual(1, removed)
            self.assertTrue(marker_path.is_file())
            self.assertTrue(sample_path.is_file(), "The original demo XML must be kept")
            self.assertTrue(genuine_path.is_file(), "A user's original XML must be kept")

            with closing(sqlite3.connect(database_path)) as connection:
                sessions = connection.execute(
                    "SELECT id FROM scan_sessions ORDER BY id"
                ).fetchall()
                self.assertEqual([(2,)], sessions)
                for table in ("scan_results", "tags", "uploads"):
                    self.assertEqual(
                        [(2,)],
                        connection.execute(
                            f"SELECT session_id FROM {table}"
                        ).fetchall(),
                    )
                self.assertEqual(
                    [("198.51.100.20", "My device")],
                    connection.execute(
                        "SELECT ip, device_tag FROM global_tags"
                    ).fetchall(),
                )

    def test_one_time_cleanup_does_not_clear_a_sample_import_added_later(self):
        with tempfile.TemporaryDirectory(prefix="portscope-sample-cleanup-once-") as temporary_root:
            root = Path(temporary_root)
            database_path = root / "portscope.db"
            sample_path = root / "sample.xml"
            marker_path = root / "data" / ".optional-sample-cleanup-v1"
            sample_path.write_bytes(b"<nmaprun />")

            self.assertEqual(
                0,
                remove_previous_optional_sample_import(
                    database_path,
                    sample_path,
                    marker_path,
                ),
            )

            with closing(sqlite3.connect(database_path)) as connection:
                connection.executescript(
                    """
                    CREATE TABLE scan_sessions (id INTEGER PRIMARY KEY, xml_path TEXT);
                    CREATE TABLE scan_results (id INTEGER PRIMARY KEY, session_id INTEGER);
                    CREATE TABLE tags (id INTEGER PRIMARY KEY, session_id INTEGER);
                    CREATE TABLE uploads (id INTEGER PRIMARY KEY, session_id INTEGER);
                    """
                )
                connection.execute(
                    "INSERT INTO scan_sessions (id, xml_path) VALUES (?, ?)",
                    (1, str(sample_path)),
                )
                connection.commit()

            self.assertEqual(
                0,
                remove_previous_optional_sample_import(
                    database_path,
                    sample_path,
                    marker_path,
                ),
            )
            with closing(sqlite3.connect(database_path)) as connection:
                self.assertEqual(
                    [(1,)],
                    connection.execute("SELECT id FROM scan_sessions").fetchall(),
                )

    def test_one_time_cleanup_leaves_genuine_session_unchanged(self):
        with tempfile.TemporaryDirectory(prefix="portscope-genuine-scan-") as temporary_root:
            root = Path(temporary_root)
            database_path = root / "portscope.db"
            bundled_sample = root / "current-bundled-sample.xml"
            old_demo_import = root / "previous-demo-copy.xml"
            genuine_path = root / "genuine-scan.xml"
            marker_path = root / "data" / ".optional-sample-cleanup-v1"

            bundled_sample.write_bytes(b"<nmaprun><host><address addr='203.0.113.1'/></host></nmaprun>")
            old_demo_import.write_bytes(b"<nmaprun><host><address addr='192.0.2.10'/></host></nmaprun>")
            genuine_path.write_bytes(b"<nmaprun><host><address addr='198.51.100.20'/></host></nmaprun>")

            with closing(sqlite3.connect(database_path)) as connection:
                connection.executescript(
                    """
                    CREATE TABLE scan_sessions (id INTEGER PRIMARY KEY, xml_path TEXT);
                    CREATE TABLE scan_results (id INTEGER PRIMARY KEY, session_id INTEGER);
                    CREATE TABLE tags (id INTEGER PRIMARY KEY, session_id INTEGER);
                    CREATE TABLE uploads (id INTEGER PRIMARY KEY, session_id INTEGER);
                    """
                )
                connection.executemany(
                    "INSERT INTO scan_sessions (id, xml_path) VALUES (?, ?)",
                    [(1, str(old_demo_import)), (2, str(genuine_path))],
                )
                connection.commit()

            removed = remove_previous_optional_sample_import(
                database_path,
                bundled_sample,
                marker_path,
            )

            self.assertEqual(0, removed)
            with closing(sqlite3.connect(database_path)) as connection:
                self.assertEqual(
                    [(1,), (2,)],
                    connection.execute("SELECT id FROM scan_sessions ORDER BY id").fetchall(),
                )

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
