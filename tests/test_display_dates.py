"""Tests for readable scan import timestamps in the UI."""

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.utils import db_utils


class ScanDisplayDateTests(unittest.TestCase):
    def setUp(self):
        self.temporary_root = tempfile.TemporaryDirectory(prefix="portscope-dates-")
        self.database_path = Path(self.temporary_root.name) / "dates.db"
        self.connection = sqlite3.connect(self.database_path)
        self.connection.executescript(
            """
            CREATE TABLE scan_sessions (
                id INTEGER PRIMARY KEY,
                timestamp TEXT,
                scan_type TEXT
            );
            CREATE TABLE uploads (
                id INTEGER PRIMARY KEY,
                filename TEXT,
                upload_time TEXT,
                session_id INTEGER
            );
            """
        )
        self.connection.execute(
            "INSERT INTO scan_sessions (id, timestamp, scan_type) VALUES (1, ?, ?)",
            ("baf131b0ae", "nmap"),
        )
        self.connection.execute(
            "INSERT INTO uploads (filename, upload_time, session_id) VALUES (?, ?, ?)",
            (
                "sample_nmap_20261208.xml",
                "2026-12-09T14:16:30.123456",
                1,
            ),
        )
        self.connection.commit()
        self.connection.close()
        self.database_patch = patch.object(db_utils, "DB_PATH", str(self.database_path))
        self.database_patch.start()

    def tearDown(self):
        self.database_patch.stop()
        self.temporary_root.cleanup()

    def test_scan_history_uses_readable_import_time(self):
        scans = db_utils.get_scan_summaries()

        self.assertEqual(
            [(1, "Dec 09, 2026 · 14:16", "nmap")],
            scans,
        )

    def test_scan_history_date_filter_uses_stored_iso_date(self):
        scans = db_utils.get_scan_summaries(timestamp="2026-12-09")

        self.assertEqual(1, len(scans))
        self.assertEqual("Dec 09, 2026 · 14:16", scans[0][1])

    def test_comparison_session_info_uses_readable_import_time(self):
        timestamp, scan_type = db_utils.get_session_info(1)

        self.assertEqual("Dec 09, 2026 · 14:16", timestamp)
        self.assertEqual("nmap", scan_type)

    def test_scan_capture_time_uses_original_nmap_timestamp(self):
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute(
                "INSERT INTO scan_sessions (id, timestamp, scan_type) VALUES (?, ?, ?)",
                (3, "2025-11-18 09:09:38", "syn"),
            )
            connection.commit()
        finally:
            connection.close()

        self.assertEqual(
            "Nov 18, 2025 · 09:09",
            db_utils.get_scan_capture_time(3),
        )

    def test_legacy_timestamp_is_preserved_when_no_upload_time_exists(self):
        connection = sqlite3.connect(self.database_path)
        try:
            connection.execute(
                "INSERT INTO scan_sessions (id, timestamp, scan_type) VALUES (?, ?, ?)",
                (2, "2026-12-08T21:02:22", "nmap"),
            )
            connection.commit()
        finally:
            connection.close()

        scans = db_utils.get_scan_summaries()
        legacy_scan = next(scan for scan in scans if scan[0] == 2)
        self.assertEqual("Dec 08, 2026 · 21:02", legacy_scan[1])


if __name__ == "__main__":
    unittest.main()
