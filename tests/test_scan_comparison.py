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
        mac="",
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
                    session_id, ip, "", mac, "", protocol, port, state,
                    service, "", version, "", "", "", "", "", 0,
                ),
            )

    def test_comparison_withholds_port_diff_when_nonempty_macs_disagree(self):
        ip = "192.0.2.53"
        old_mac = "AA:BB:CC:DD:EE:01"
        new_mac = "AA:BB:CC:DD:EE:02"
        self.insert_result(self.old_id, "tcp", 22, "ssh", "9.5", ip=ip, mac=old_mac)
        self.insert_result(self.new_id, "tcp", 22, "ssh", "9.6", ip=ip, mac=new_mac)

        diff = db_utils.compute_diff(self.old_id, self.new_id)

        self.assertEqual({}, diff["port_changes"])
        self.assertEqual(
            [{"ip": ip, "old_macs": [old_mac], "new_macs": [new_mac]}],
            diff["identity_mismatches"],
        )

        response = self.client.get(
            "/compare/view",
            query_string={"old_id": self.old_id, "new_id": self.new_id},
        )
        self.assertEqual(200, response.status_code)
        page = " ".join(response.get_data(as_text=True).split())
        self.assertIn("Device identity needs review", page)
        self.assertIn(old_mac, page)
        self.assertIn(new_mac, page)
        self.assertIn("Port details were withheld", page)

    def test_comparison_uses_global_tag_for_the_matching_mac(self):
        ip = "192.0.2.54"
        mac = "AA:BB:CC:DD:EE:03"
        self.insert_result(self.old_id, "tcp", 22, "ssh", "9.5", ip=ip, mac=mac)
        self.insert_result(self.new_id, "tcp", 22, "ssh", "9.6", ip=ip, mac="aa-bb-cc-dd-ee-03")

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                "INSERT INTO global_tags (ip, mac_addr, device_tag, service_tag) VALUES (?, ?, ?, ?)",
                (ip, "aa-bb-cc-dd-ee-03", "Known host", "Admin device"),
            )

        diff = db_utils.compute_diff(self.old_id, self.new_id)

        self.assertEqual(
            ["Device: Known host", "Service: Admin device"],
            diff["port_changes"][ip]["tags"],
        )

    def test_comparison_falls_back_to_ip_when_mac_is_missing_on_one_side(self):
        ip = "192.0.2.56"
        self.insert_result(
            self.old_id, "tcp", 22, "ssh", "9.5",
            ip=ip, mac="AA:BB:CC:DD:EE:10",
        )
        self.insert_result(self.new_id, "tcp", 22, "ssh", "9.6", ip=ip)

        diff = db_utils.compute_diff(self.old_id, self.new_id)

        self.assertEqual([], diff["identity_mismatches"])
        self.assertIn(ip, diff["port_changes"])
        row = diff["port_changes"][ip]["side_by_side"][0]
        self.assertEqual("changed", row["change_type"])
        self.assertEqual("9.5", row["full_old"]["version"])
        self.assertEqual("9.6", row["full_new"]["version"])

    def test_comparison_page_explains_snapshot_limitations(self):
        response = self.client.get(
            "/compare/view",
            query_string={"old_id": self.old_id, "new_id": self.new_id},
        )

        self.assertEqual(200, response.status_code)
        rendered_text = " ".join(response.get_data(as_text=True).split())
        self.assertIn("not necessarily offline", rendered_text)

    def test_compare_form_shows_two_session_selectors(self):
        response = self.client.get("/compare")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn('name="old_id"', page)
        self.assertIn('name="new_id"', page)
        self.assertIn("Compare selected scans", page)

    def test_compare_form_defaults_to_earlier_then_later_session(self):
        response = self.client.get("/compare")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        earlier_select = page.split('id="old_id"', 1)[1].split("</select>", 1)[0]
        later_select = page.split('id="new_id"', 1)[1].split("</select>", 1)[0]

        self.assertIn(f'value="{self.old_id}" selected', earlier_select)
        self.assertIn(f'value="{self.new_id}" selected', later_select)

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

    def test_new_and_missing_hosts_are_not_double_counted_as_port_changes(self):
        old_only_ip = "192.0.2.60"
        new_only_ip = "192.0.2.61"
        self.insert_result(self.old_id, "tcp", 22, "ssh", "9.6", ip=old_only_ip)
        self.insert_result(self.new_id, "tcp", 443, "https", "2.0", ip=new_only_ip)

        diff = db_utils.compute_diff(self.old_id, self.new_id)

        self.assertEqual([new_only_ip], diff["added_hosts"])
        self.assertEqual([old_only_ip], diff["removed_hosts"])
        self.assertEqual({}, diff["port_changes"])

        response = self.client.get(
            "/compare/view",
            query_string={"old_id": self.old_id, "new_id": self.new_id},
        )
        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn("PORT CHANGES ON SHARED IPs", page)
        self.assertIn("Hosts recorded only in the later scan", page)
        self.assertIn("Hosts missing from the later scan", page)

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

    def test_comparison_table_adds_mobile_labels_to_each_change_field(self):
        self.insert_result(self.old_id, "tcp", 22, "ssh", "9.5")
        self.insert_result(self.new_id, "tcp", 22, "ssh", "9.6")

        response = self.client.get(
            "/compare/view",
            query_string={"old_id": self.old_id, "new_id": self.new_id},
        )

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        for label in ("Port", "Protocol", "Change", "Earlier", "Later", "Details"):
            self.assertIn(f'data-label="{label}"', page)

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
