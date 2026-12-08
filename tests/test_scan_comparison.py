"""Regression tests for protocol-aware scan comparison and drill-down."""

import os

# app.config requires a secret at import time; this value is test-only.
os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from flask import Flask

from app.routes import (
    compare as compare_routes,
    core as core_routes,
    my_network as my_network_routes,
    tagging as tagging_routes,
)
from app.utils import db_utils


class ScanComparisonTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "comparison-test.db"
        self.original_db_path = db_utils.DB_PATH
        db_utils.DB_PATH = str(self.database_path)
        db_utils.init_db()

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO scan_sessions (timestamp, scan_type) VALUES (?, ?)",
                ("2026-12-08 08:00:00", "baseline"),
            )
            self.old_id = cursor.lastrowid
            cursor.execute(
                "INSERT INTO scan_sessions (timestamp, scan_type) VALUES (?, ?)",
                ("2026-12-08 08:10:00", "follow-up"),
            )
            self.new_id = cursor.lastrowid

        template_folder = Path(__file__).resolve().parents[1] / "app" / "templates"
        app = Flask(__name__, template_folder=str(template_folder))
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        app.register_blueprint(core_routes.bp)
        app.register_blueprint(compare_routes.bp)
        app.register_blueprint(my_network_routes.bp)
        app.register_blueprint(tagging_routes.bp)
        self.client = app.test_client()

    def tearDown(self):
        db_utils.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def insert_result(
        self,
        session_id,
        protocol,
        port,
        service,
        version,
        *,
        ip="192.0.2.53",
        state="open",
    ):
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
                    session_id, ip, "", "", "", protocol, port, state,
                    service, "", version, "", "", "", "", "", 0,
                ),
            )

    def test_same_numeric_port_is_compared_independently_for_tcp_and_udp(self):
        # Insert TCP first and UDP second in both sessions. A port-only dictionary
        # key overwrites the TCP record with UDP and loses the actual TCP change.
        self.insert_result(self.old_id, "tcp", 53, "domain", "1.0")
        self.insert_result(self.old_id, "udp", 53, "domain", "1.0")
        self.insert_result(self.new_id, "tcp", 53, "domain", "2.0")
        self.insert_result(self.new_id, "udp", 53, "domain", "1.0")

        diff = db_utils.compute_diff(self.old_id, self.new_id)

        rows = diff["port_changes"]["192.0.2.53"]["side_by_side"]
        self.assertEqual(
            [("tcp", 53, "changed")],
            [(row["protocol"], row["port"], row["change_type"]) for row in rows],
        )
        self.assertEqual("1.0", rows[0]["full_old"]["version"])
        self.assertEqual("2.0", rows[0]["full_new"]["version"])

    def test_added_and_removed_ports_are_classified(self):
        self.insert_result(self.old_id, "tcp", 22, "ssh", "9.6")
        self.insert_result(self.new_id, "tcp", 443, "https", "2.0")

        diff = db_utils.compute_diff(self.old_id, self.new_id)
        rows = diff["port_changes"]["192.0.2.53"]["side_by_side"]
        by_port = {(row["protocol"], row["port"]): row for row in rows}

        self.assertEqual("removed", by_port[("tcp", 22)]["change_type"])
        self.assertEqual("added", by_port[("tcp", 443)]["change_type"])
        self.assertEqual("—", by_port[("tcp", 22)]["full_new"]["state"])
        self.assertEqual("open", by_port[("tcp", 443)]["full_new"]["state"])

    def test_full_info_route_handles_an_added_port_and_uses_its_protocol(self):
        self.insert_result(self.new_id, "tcp", 443, "https", "2.0")

        response = self.client.get(
            "/compare/full_info",
            query_string={
                "old_id": self.old_id,
                "new_id": self.new_id,
                "ip": "192.0.2.53",
                "port": 443,
                "protocol": "tcp",
            },
        )

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn("192.0.2.53:443/TCP", page)
        self.assertIn("https", page)
        self.assertIn("—", page)

    def test_detailed_port_info_filters_by_protocol(self):
        self.insert_result(self.old_id, "tcp", 53, "domain", "tcp-old")
        self.insert_result(self.old_id, "udp", 53, "domain", "udp-old")
        self.insert_result(self.new_id, "tcp", 53, "domain", "tcp-new")
        self.insert_result(self.new_id, "udp", 53, "domain", "udp-new")

        old_info, new_info = db_utils.get_detailed_port_info(
            self.old_id, self.new_id, "192.0.2.53", 53, "udp"
        )

        self.assertEqual("udp", old_info["protocol"])
        self.assertEqual("udp-old", old_info["version"])
        self.assertEqual("udp", new_info["protocol"])
        self.assertEqual("udp-new", new_info["version"])


if __name__ == "__main__":
    unittest.main()
