"""Tests for consistent SQLite paths in scan deletion and restore routes."""

import os

# app.config requires SECRET_KEY at import time; this value is only for tests.
os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from flask import Flask

from app.routes import core
from app.utils import db_utils


class CoreDatabasePathTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_root = Path(self.temp_dir.name)
        self.database_path = self.temp_root / "portscope-test.db"
        self.working_directory = self.temp_root / "different-working-directory"
        self.working_directory.mkdir()

        self.original_core_db_path = core.DB_PATH
        self.original_utils_db_path = db_utils.DB_PATH
        self.original_cwd = os.getcwd()

        core.DB_PATH = str(self.database_path)
        db_utils.DB_PATH = str(self.database_path)
        db_utils.init_db()

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_sessions (timestamp, scan_type, xml_path, log_path, log_text)
                VALUES (?, ?, ?, ?, ?)
                """,
                ("2026-12-08 07:00:00", "test", "fixture.xml", "", ""),
            )
            self.session_id = cursor.lastrowid
            conn.execute(
                """
                INSERT INTO scan_results (
                    session_id, ip, hostname, mac_addr, vendor, protocol, port,
                    state, service, product, version, os, cpe, uptime,
                    last_boot, script, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.session_id, "192.0.2.10", "test-host", "", "", "tcp", 22,
                    "open", "ssh", "OpenSSH", "9.6", "Linux", "", "", "", "", 5,
                ),
            )

        app = Flask(__name__)
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        app.register_blueprint(core.bp)
        self.client = app.test_client()

    def tearDown(self):
        os.chdir(self.original_cwd)
        core.DB_PATH = self.original_core_db_path
        db_utils.DB_PATH = self.original_utils_db_path
        self.temp_dir.cleanup()

    def test_delete_and_restore_use_configured_database_outside_project_directory(self):
        os.chdir(self.working_directory)
        try:
            delete_response = self.client.post(f"/delete/{self.session_id}")
            self.assertEqual(302, delete_response.status_code)

            with closing(sqlite3.connect(self.database_path)) as conn, conn:
                remaining = conn.execute(
                    "SELECT COUNT(*) FROM scan_sessions"
                ).fetchone()[0]
            self.assertEqual(0, remaining)

            restore_response = self.client.post("/undo_delete")
            self.assertEqual(302, restore_response.status_code)

            with closing(sqlite3.connect(self.database_path)) as conn, conn:
                sessions = conn.execute(
                    "SELECT timestamp, scan_type FROM scan_sessions"
                ).fetchall()
                restored_results = conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM scan_results
                    WHERE session_id = (
                        SELECT id FROM scan_sessions ORDER BY id DESC LIMIT 1
                    )
                    """
                ).fetchone()[0]

            self.assertEqual([("2026-12-08 07:00:00", "test")], sessions)
            self.assertEqual(1, restored_results)
            self.assertFalse((self.working_directory / "nmap_results.db").exists())
        finally:
            os.chdir(self.original_cwd)


if __name__ == "__main__":
    unittest.main()
