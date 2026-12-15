"""Tests for the simple scan-session deletion route and configured database path."""

import os
os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from flask import Flask

from app.routes import compare, core, scans, tagging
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
            self.target_id = self._insert_session(conn, "target")
            self.other_id = self._insert_session(conn, "keep")

            for session_id, ip in (
                (self.target_id, "192.0.2.10"),
                (self.other_id, "192.0.2.20"),
            ):
                conn.execute(
                    """
                    INSERT INTO scan_results (
                        session_id, ip, hostname, mac_addr, vendor, protocol, port,
                        state, service, product, version, os, cpe, uptime,
                        last_boot, script, risk_score
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id, ip, "test-host", "", "", "tcp", 22,
                        "open", "ssh", "OpenSSH", "9.6", "Linux", "", "", "", "", 5,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO tags (session_id, ip, tag_type, tag_value)
                    VALUES (?, ?, 'device', ?)
                    """,
                    (session_id, ip, f"Device {session_id}"),
                )
                conn.execute(
                    """
                    INSERT INTO uploads (filename, upload_time, session_id)
                    VALUES (?, ?, ?)
                    """,
                    (f"scan-{session_id}.xml", "2026-12-08T07:00:00", session_id),
                )

                conn.execute(
                    """
                    INSERT INTO global_tags (ip, mac_addr, device_tag, service_tag)
                    VALUES (?, ?, ?, ?)
                    """,
                    (ip, f"AA:BB:CC:DD:EE:{session_id:02d}", f"Global device {session_id}", ""),
                )

        template_folder = Path(__file__).resolve().parents[1] / "app" / "templates"
        app = Flask(__name__, template_folder=str(template_folder))
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        for blueprint in (core.bp, compare.bp, scans.bp, tagging.bp):
            app.register_blueprint(blueprint)
        self.client = app.test_client()

    @staticmethod
    def _insert_session(conn, scan_type):
        cursor = conn.execute(
            """
            INSERT INTO scan_sessions (timestamp, scan_type, xml_path, log_path, log_text)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("2026-12-08 07:00:00", scan_type, "fixture.xml", "", ""),
        )
        return cursor.lastrowid

    def tearDown(self):
        os.chdir(self.original_cwd)
        core.DB_PATH = self.original_core_db_path
        db_utils.DB_PATH = self.original_utils_db_path
        self.temp_dir.cleanup()

    def test_delete_uses_configured_database_and_removes_only_selected_session(self):
        os.chdir(self.working_directory)
        try:
            response = self.client.post(f"/delete/{self.target_id}")
            self.assertEqual(302, response.status_code)

            with closing(sqlite3.connect(self.database_path)) as conn:
                sessions = conn.execute(
                    "SELECT id FROM scan_sessions ORDER BY id"
                ).fetchall()
                results = conn.execute(
                    "SELECT session_id, ip FROM scan_results ORDER BY session_id"
                ).fetchall()
                tags = conn.execute(
                    "SELECT session_id, ip FROM tags ORDER BY session_id"
                ).fetchall()
                uploads = conn.execute(
                    "SELECT session_id, filename FROM uploads ORDER BY session_id"
                ).fetchall()

            self.assertEqual([(self.other_id,)], sessions)
            self.assertEqual([(self.other_id, "192.0.2.20")], results)
            self.assertEqual([(self.other_id, "192.0.2.20")], tags)
            self.assertEqual([(self.other_id, f"scan-{self.other_id}.xml")], uploads)
            self.assertFalse((self.working_directory / "nmap_results.db").exists())
        finally:
            os.chdir(self.original_cwd)

    def test_missing_session_does_not_delete_other_data(self):
        response = self.client.post("/delete/99999")
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            session_count = conn.execute("SELECT COUNT(*) FROM scan_sessions").fetchone()[0]
            result_count = conn.execute("SELECT COUNT(*) FROM scan_results").fetchone()[0]

        self.assertEqual(2, session_count)
        self.assertEqual(2, result_count)


    def test_workspace_history_shows_host_and_open_port_counts_per_session(self):
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                """
                INSERT INTO scan_results (
                    session_id, ip, hostname, mac_addr, vendor, protocol, port,
                    state, service, product, version, os, cpe, uptime,
                    last_boot, script, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.target_id, "192.0.2.11", "second-host", "", "", "tcp", 443,
                    "open", "https", "nginx", "", "Linux", "", "", "", "", 0,
                ),
            )
            conn.execute(
                """
                INSERT INTO scan_results (
                    session_id, ip, hostname, mac_addr, vendor, protocol, port,
                    state, service, product, version, os, cpe, uptime,
                    last_boot, script, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.target_id, "192.0.2.10", "test-host", "", "", "tcp", 23,
                    "closed", "telnet", "", "", "Linux", "", "", "", "", 0,
                ),
            )

        response = self.client.get("/")

        self.assertEqual(200, response.status_code)
        page_text = " ".join(response.get_data(as_text=True).split())
        self.assertIn("2 hosts · 2 open ports", page_text)
        self.assertIn("1 host · 1 open port", page_text)
        self.assertIn('data-label="Session"', page_text)
        self.assertIn('data-label="Imported"', page_text)
        self.assertIn('data-label="Scan type"', page_text)
        self.assertIn('data-label="Actions"', page_text)

    def test_compare_action_uses_total_sessions_when_history_is_filtered(self):
        response = self.client.get("/?scan_type=target")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn('class="workspace-secondary-action"', page)
        self.assertIn("1 of 2 shown", " ".join(page.split()))
        self.assertIn('class="workspace-history-tools"', page)

    def test_compare_action_is_hidden_when_only_one_session_is_saved(self):
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute("DELETE FROM scan_results WHERE session_id = ?", (self.other_id,))
            conn.execute("DELETE FROM tags WHERE session_id = ?", (self.other_id,))
            conn.execute("DELETE FROM uploads WHERE session_id = ?", (self.other_id,))
            conn.execute("DELETE FROM scan_sessions WHERE id = ?", (self.other_id,))

        response = self.client.get("/")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertNotIn('class="workspace-secondary-action"', page)

    def test_import_shortcut_is_not_duplicated_on_overview(self):
        overview = self.client.get("/")
        comparison = self.client.get("/compare")

        self.assertEqual(200, overview.status_code)
        self.assertEqual(200, comparison.status_code)
        self.assertNotIn('class="sidebar-import-link"', overview.get_data(as_text=True))
        self.assertIn('class="sidebar-import-link"', comparison.get_data(as_text=True))
        self.assertEqual(
            1,
            comparison.get_data(as_text=True).count('class="sidebar-import-link"'),
        )


    def test_workspace_reset_requires_explicit_confirmation(self):
        response = self.client.post(
            "/workspace/reset",
            data={"confirm_workspace_reset": "wrong-value"},
        )
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            counts = {
                table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("scan_sessions", "scan_results", "tags", "uploads", "global_tags")
            }

        self.assertEqual(
            {"scan_sessions": 2, "scan_results": 2, "tags": 2, "uploads": 2, "global_tags": 2},
            counts,
        )

    def test_workspace_reset_clears_all_workspace_records_without_removing_database(self):
        response = self.client.post(
            "/workspace/reset",
            data={"confirm_workspace_reset": "CLEAR_PORTSCOPE"},
        )
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            counts = {
                table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("scan_sessions", "scan_results", "tags", "uploads", "global_tags")
            }

        self.assertEqual(
            {
                "scan_sessions": 0,
                "scan_results": 0,
                "tags": 0,
                "uploads": 0,
                "global_tags": 0,
            },
            counts,
        )
        self.assertTrue(self.database_path.is_file())

    def test_undo_route_is_not_part_of_the_application(self):
        self.assertEqual(404, self.client.get("/undo_preview").status_code)
        self.assertEqual(404, self.client.post("/undo_delete").status_code)


if __name__ == "__main__":
    unittest.main()
