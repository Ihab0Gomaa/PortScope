"""Regression tests for complete, transactional scan deletion and restoration."""

import os

# app.config requires a secret at import time; this value is test-only.
os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from flask import Flask

from app.routes import core
from app.utils import db_utils


class DeleteUndoIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.database_path = self.root / "delete-undo.db"
        self.upload_dir = self.root / "uploads"
        self.upload_dir.mkdir()
        self.xml_path = self.upload_dir / "scan_test.xml"
        self.log_path = self.upload_dir / "scan_test.log"
        self.xml_path.write_text("<nmaprun>fixture</nmaprun>", encoding="utf-8")
        self.log_path.write_text("synthetic scan log", encoding="utf-8")

        self.original_core_db_path = core.DB_PATH
        self.original_utils_db_path = db_utils.DB_PATH
        core.DB_PATH = str(self.database_path)
        db_utils.DB_PATH = str(self.database_path)
        db_utils.init_db()

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO scan_sessions (
                    timestamp, scan_type, xml_path, log_path, log_text
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    "2026-12-08 09:20:00",
                    "inventory",
                    str(self.xml_path),
                    str(self.log_path),
                    "complete database log text",
                ),
            )
            self.target_session_id = cursor.lastrowid
            cursor.execute(
                """
                INSERT INTO scan_sessions (
                    timestamp, scan_type, xml_path, log_path, log_text
                ) VALUES (?, ?, ?, ?, ?)
                """,
                ("2026-12-08 09:30:00", "security", "", "", "other session log"),
            )
            self.other_session_id = cursor.lastrowid

            self.target_result_id = self._insert_result(
                cursor,
                self.target_session_id,
                "192.0.2.70",
                "AA:BB:CC:DD:EE:70",
                443,
                "https",
                "target banner and metadata",
            )
            self.other_result_id = self._insert_result(
                cursor,
                self.other_session_id,
                "192.0.2.71",
                "AA:BB:CC:DD:EE:71",
                22,
                "ssh",
                "other session result",
            )

            cursor.execute(
                """
                INSERT INTO tags (session_id, ip, tag_type, tag_value)
                VALUES (?, ?, ?, ?)
                """,
                (self.target_session_id, "192.0.2.70", "device", "Target Server"),
            )
            cursor.execute(
                """
                INSERT INTO tags (session_id, ip, tag_type, tag_value)
                VALUES (?, ?, ?, ?)
                """,
                (self.target_session_id, "192.0.2.70", "service", "Public Web"),
            )
            cursor.execute(
                """
                INSERT INTO tags (session_id, ip, tag_type, tag_value)
                VALUES (?, ?, ?, ?)
                """,
                (self.other_session_id, "192.0.2.71", "device", "Other Host"),
            )

            cursor.execute(
                """
                INSERT INTO global_tags (ip, mac_addr, device_tag, service_tag)
                VALUES (?, ?, ?, ?)
                """,
                ("192.0.2.70", "AA:BB:CC:DD:EE:70", "Persistent Device", "Persistent Role"),
            )
            cursor.execute(
                """
                INSERT INTO user_network (device_name, ip, mac_addr, status)
                VALUES (?, ?, ?, ?)
                """,
                ("Trusted Device", "192.0.2.70", "AA:BB:CC:DD:EE:70", "safe"),
            )

            cursor.execute(
                """
                INSERT INTO uploads (filename, upload_time, session_id)
                VALUES (?, ?, ?)
                """,
                ("scan_test.xml", "2026-12-08T09:20:00", self.target_session_id),
            )
            self.target_upload_id = cursor.lastrowid
            cursor.execute(
                """
                INSERT INTO uploads (filename, upload_time, session_id)
                VALUES (?, ?, ?)
                """,
                ("other_scan.xml", "2026-12-08T09:30:00", self.other_session_id),
            )
            self.other_upload_id = cursor.lastrowid

        template_folder = Path(__file__).resolve().parents[1] / "app" / "templates"
        app = Flask(__name__, template_folder=str(template_folder))
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        app.register_blueprint(core.bp)
        self.client = app.test_client()

    @staticmethod
    def _insert_result(cursor, session_id, ip, mac, port, service, script):
        cursor.execute(
            """
            INSERT INTO scan_results (
                session_id, ip, hostname, mac_addr, vendor, protocol, port,
                state, service, product, version, os, cpe, uptime,
                last_boot, script, risk_score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id, ip, "fixture-host", mac, "Fixture Vendor", "tcp", port,
                "open", service, "Fixture Product", "1.2.3", "Fixture OS",
                "cpe:/a:fixture", "3600", "2026-12-08T08:20:00Z", script, 7,
            ),
        )
        return cursor.lastrowid

    def tearDown(self):
        core.DB_PATH = self.original_core_db_path
        db_utils.DB_PATH = self.original_utils_db_path
        self.temp_dir.cleanup()

    def test_delete_removes_only_target_session_data_and_detaches_uploads(self):
        response = self.client.post(f"/delete/{self.target_session_id}")
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            self.assertIsNone(
                conn.execute(
                    "SELECT id FROM scan_sessions WHERE id = ?",
                    (self.target_session_id,),
                ).fetchone()
            )
            self.assertEqual(
                0,
                conn.execute(
                    "SELECT COUNT(*) FROM scan_results WHERE session_id = ?",
                    (self.target_session_id,),
                ).fetchone()[0],
            )
            self.assertEqual(
                0,
                conn.execute(
                    "SELECT COUNT(*) FROM tags WHERE session_id = ?",
                    (self.target_session_id,),
                ).fetchone()[0],
            )
            self.assertEqual(
                (None,),
                conn.execute(
                    "SELECT session_id FROM uploads WHERE id = ?",
                    (self.target_upload_id,),
                ).fetchone(),
            )
            self.assertEqual(
                (self.other_session_id,),
                conn.execute(
                    "SELECT id FROM scan_sessions WHERE id = ?",
                    (self.other_session_id,),
                ).fetchone(),
            )
            self.assertEqual(
                1,
                conn.execute(
                    "SELECT COUNT(*) FROM scan_results WHERE id = ? AND session_id = ?",
                    (self.other_result_id, self.other_session_id),
                ).fetchone()[0],
            )
            self.assertEqual(
                1,
                conn.execute(
                    "SELECT COUNT(*) FROM tags WHERE session_id = ? AND tag_value = 'Other Host'",
                    (self.other_session_id,),
                ).fetchone()[0],
            )
            self.assertEqual(
                1,
                conn.execute(
                    "SELECT COUNT(*) FROM global_tags WHERE ip = '192.0.2.70'",
                ).fetchone()[0],
            )
            self.assertEqual(
                1,
                conn.execute(
                    "SELECT COUNT(*) FROM user_network WHERE mac_addr = 'AA:BB:CC:DD:EE:70'",
                ).fetchone()[0],
            )
            backup_count = conn.execute(
                "SELECT COUNT(*) FROM scan_deletion_backups"
            ).fetchone()[0]

        self.assertEqual(1, backup_count)
        self.assertTrue(self.xml_path.exists())
        self.assertTrue(self.log_path.exists())

        with self.client.session_transaction() as browser_session:
            self.assertIn("last_deleted_token", browser_session)
            self.assertNotIn("last_deleted", browser_session)

    def test_undo_restores_session_log_results_tags_uploads_and_file_references(self):
        self.client.post(f"/delete/{self.target_session_id}")
        response = self.client.post("/undo_delete")
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            restored_session = conn.execute(
                """
                SELECT id, timestamp, scan_type, xml_path, log_path, log_text
                FROM scan_sessions WHERE id = ?
                """,
                (self.target_session_id,),
            ).fetchone()
            result = conn.execute(
                "SELECT * FROM scan_results WHERE id = ?",
                (self.target_result_id,),
            ).fetchone()
            tags = conn.execute(
                """
                SELECT session_id, ip, tag_type, tag_value
                FROM tags WHERE session_id = ?
                ORDER BY tag_type
                """,
                (self.target_session_id,),
            ).fetchall()
            upload = conn.execute(
                """
                SELECT id, filename, upload_time, session_id
                FROM uploads WHERE id = ?
                """,
                (self.target_upload_id,),
            ).fetchone()
            other_upload = conn.execute(
                "SELECT session_id FROM uploads WHERE id = ?",
                (self.other_upload_id,),
            ).fetchone()
            backup_count = conn.execute(
                "SELECT COUNT(*) FROM scan_deletion_backups"
            ).fetchone()[0]

        self.assertEqual(
            (
                self.target_session_id,
                "2026-12-08 09:20:00",
                "inventory",
                str(self.xml_path),
                str(self.log_path),
                "complete database log text",
            ),
            restored_session,
        )
        self.assertEqual(self.target_session_id, result[1])
        self.assertEqual("target banner and metadata", result[16])
        self.assertEqual(
            [
                (self.target_session_id, "192.0.2.70", "device", "Target Server"),
                (self.target_session_id, "192.0.2.70", "service", "Public Web"),
            ],
            tags,
        )
        self.assertEqual(
            (
                self.target_upload_id,
                "scan_test.xml",
                "2026-12-08T09:20:00",
                self.target_session_id,
            ),
            upload,
        )
        self.assertEqual((self.other_session_id,), other_upload)
        self.assertEqual(0, backup_count)
        self.assertTrue(self.xml_path.exists())
        self.assertTrue(self.log_path.exists())

        with self.client.session_transaction() as browser_session:
            self.assertNotIn("last_deleted_token", browser_session)

    def test_restore_preview_uses_correct_result_columns(self):
        self.client.post(f"/delete/{self.target_session_id}")
        response = self.client.get("/undo_preview")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn("complete database log text", page)
        self.assertIn("192.0.2.70", page)
        self.assertIn("443", page)
        self.assertIn("tcp", page)
        self.assertIn("https", page)
        self.assertIn("open", page)

    def test_delete_of_missing_session_does_not_create_undo_backup(self):
        response = self.client.post("/delete/999999")
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            backup_count = conn.execute(
                "SELECT COUNT(*) FROM scan_deletion_backups"
            ).fetchone()[0]

        self.assertEqual(0, backup_count)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("last_deleted_token", browser_session)

    def test_failed_delete_rolls_back_children_uploads_and_backup(self):
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                """
                CREATE TRIGGER reject_session_delete
                BEFORE DELETE ON scan_sessions
                BEGIN
                    SELECT RAISE(ABORT, 'forced delete failure');
                END
                """
            )

        response = self.client.post(f"/delete/{self.target_session_id}")
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            self.assertIsNotNone(
                conn.execute(
                    "SELECT id FROM scan_sessions WHERE id = ?",
                    (self.target_session_id,),
                ).fetchone()
            )
            self.assertEqual(
                1,
                conn.execute(
                    "SELECT COUNT(*) FROM scan_results WHERE session_id = ?",
                    (self.target_session_id,),
                ).fetchone()[0],
            )
            self.assertEqual(
                2,
                conn.execute(
                    "SELECT COUNT(*) FROM tags WHERE session_id = ?",
                    (self.target_session_id,),
                ).fetchone()[0],
            )
            self.assertEqual(
                (self.target_session_id,),
                conn.execute(
                    "SELECT session_id FROM uploads WHERE id = ?",
                    (self.target_upload_id,),
                ).fetchone(),
            )
            self.assertEqual(
                0,
                conn.execute(
                    "SELECT COUNT(*) FROM scan_deletion_backups"
                ).fetchone()[0],
            )
            conn.execute("DROP TRIGGER reject_session_delete")

        with self.client.session_transaction() as browser_session:
            self.assertNotIn("last_deleted_token", browser_session)

    def test_failed_restore_keeps_backup_for_a_later_retry(self):
        self.client.post(f"/delete/{self.target_session_id}")

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                """
                CREATE TRIGGER reject_result_restore
                BEFORE INSERT ON scan_results
                BEGIN
                    SELECT RAISE(ABORT, 'forced restore failure');
                END
                """
            )

        failed_response = self.client.post("/undo_delete")
        self.assertEqual(302, failed_response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            self.assertIsNone(
                conn.execute(
                    "SELECT id FROM scan_sessions WHERE id = ?",
                    (self.target_session_id,),
                ).fetchone()
            )
            self.assertEqual(
                1,
                conn.execute(
                    "SELECT COUNT(*) FROM scan_deletion_backups"
                ).fetchone()[0],
            )

        with self.client.session_transaction() as browser_session:
            self.assertIn("last_deleted_token", browser_session)

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute("DROP TRIGGER reject_result_restore")

        retry_response = self.client.post("/undo_delete")
        self.assertEqual(302, retry_response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            self.assertIsNotNone(
                conn.execute(
                    "SELECT id FROM scan_sessions WHERE id = ?",
                    (self.target_session_id,),
                ).fetchone()
            )
            self.assertEqual(
                1,
                conn.execute(
                    "SELECT COUNT(*) FROM scan_results WHERE session_id = ?",
                    (self.target_session_id,),
                ).fetchone()[0],
            )
            self.assertEqual(
                0,
                conn.execute(
                    "SELECT COUNT(*) FROM scan_deletion_backups"
                ).fetchone()[0],
            )

    def test_orphan_cleanup_does_not_invalidate_a_valid_undo_snapshot(self):
        self.client.post(f"/delete/{self.target_session_id}")

        cleanup_response = self.client.post("/cleanup_orphans")
        self.assertEqual(302, cleanup_response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            backup_count = conn.execute(
                "SELECT COUNT(*) FROM scan_deletion_backups"
            ).fetchone()[0]

        self.assertEqual(1, backup_count)
        preview_response = self.client.get("/undo_preview")
        self.assertEqual(200, preview_response.status_code)

        restore_response = self.client.post("/undo_delete")
        self.assertEqual(302, restore_response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            self.assertIsNotNone(
                conn.execute(
                    "SELECT id FROM scan_sessions WHERE id = ?",
                    (self.target_session_id,),
                ).fetchone()
            )

    def test_restore_uses_new_id_if_original_session_id_was_reused(self):
        self.client.post(f"/delete/{self.target_session_id}")

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                """
                INSERT INTO scan_sessions (
                    id, timestamp, scan_type, xml_path, log_path, log_text
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    self.target_session_id,
                    "2026-12-08 09:40:00",
                    "replacement",
                    "",
                    "",
                    "replacement data must remain untouched",
                ),
            )

        response = self.client.post("/undo_delete")
        self.assertEqual(302, response.status_code)

        with closing(sqlite3.connect(self.database_path)) as conn:
            sessions = conn.execute(
                """
                SELECT id, scan_type, log_text
                FROM scan_sessions
                ORDER BY id
                """
            ).fetchall()
            restored_id = conn.execute(
                """
                SELECT session_id FROM scan_results
                WHERE id = ?
                """,
                (self.target_result_id,),
            ).fetchone()[0]
            upload_session_id = conn.execute(
                "SELECT session_id FROM uploads WHERE id = ?",
                (self.target_upload_id,),
            ).fetchone()[0]

        self.assertIn(
            (
                self.target_session_id,
                "replacement",
                "replacement data must remain untouched",
            ),
            sessions,
        )
        self.assertNotEqual(self.target_session_id, restored_id)
        self.assertEqual(restored_id, upload_session_id)
        self.assertIn((restored_id, "inventory", "complete database log text"), sessions)


if __name__ == "__main__":
    unittest.main()
