"""Regression coverage for scan-scoped and device-scoped tag integrity."""

import os

# app.config requires a secret at import time; this value is test-only.
os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from flask import Flask

from app.routes import compare, core, scans, tagging
from app.utils import db_utils, parse2_nmap


class TagIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "tag-integrity.db"

        self.original_db_paths = {
            "db_utils": db_utils.DB_PATH,
            "scans": scans.DB_PATH,
            "tagging": tagging.DB_PATH,
            "parser": parse2_nmap.DB_PATH,
        }
        db_utils.DB_PATH = str(self.database_path)
        scans.DB_PATH = str(self.database_path)
        tagging.DB_PATH = str(self.database_path)
        parse2_nmap.DB_PATH = str(self.database_path)
        db_utils.init_db()

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO scan_sessions (timestamp, scan_type) VALUES (?, ?)",
                ("2026-12-08 09:00:00", "old"),
            )
            self.old_session_id = cursor.lastrowid
            cursor.execute(
                "INSERT INTO scan_sessions (timestamp, scan_type) VALUES (?, ?)",
                ("2026-12-08 09:10:00", "current"),
            )
            self.current_session_id = cursor.lastrowid

        template_folder = Path(__file__).resolve().parents[1] / "app" / "templates"
        app = Flask(__name__, template_folder=str(template_folder))
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        for blueprint in (core.bp, compare.bp, scans.bp, tagging.bp):
            app.register_blueprint(blueprint)
        self.client = app.test_client()

    def tearDown(self):
        db_utils.DB_PATH = self.original_db_paths["db_utils"]
        scans.DB_PATH = self.original_db_paths["scans"]
        tagging.DB_PATH = self.original_db_paths["tagging"]
        parse2_nmap.DB_PATH = self.original_db_paths["parser"]
        self.temp_dir.cleanup()

    def insert_result(self, session_id, ip, mac, port=22):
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
                    session_id, ip, "test-host", mac, "", "tcp", port,
                    "open", "ssh", "OpenSSH", "9.6", "Linux", "", "", "", "", 5,
                ),
            )

    def insert_global_tag(self, ip, mac, device="", service=""):
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                """
                INSERT INTO global_tags (ip, mac_addr, device_tag, service_tag)
                VALUES (?, ?, ?, ?)
                """,
                (ip, mac, device, service),
            )

    def insert_session_tag(self, session_id, ip, tag_type, value):
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                """
                INSERT INTO tags (session_id, ip, tag_type, tag_value)
                VALUES (?, ?, ?, ?)
                """,
                (session_id, ip, tag_type, value),
            )

    def test_get_tags_scopes_local_tag_to_requested_scan_session(self):
        ip = "192.0.2.50"
        mac = "AA:BB:CC:DD:EE:01"
        self.insert_session_tag(self.old_session_id, ip, "device", "Old session label")
        self.insert_session_tag(self.current_session_id, ip, "device", "Current session label")

        tags = db_utils.get_tags(ip, mac, self.current_session_id)

        self.assertEqual("Current session label", tags["suggested"]["device"])

    def test_get_tags_does_not_fall_back_to_another_devices_ip_tag(self):
        ip = "192.0.2.51"
        old_mac = "AA:BB:CC:DD:EE:01"
        current_mac = "AA:BB:CC:DD:EE:02"
        self.insert_global_tag(ip, old_mac, device="Previous device")

        tags = db_utils.get_tags(ip, current_mac, self.current_session_id)

        self.assertEqual("", tags["global"]["device"])

    def test_get_tags_matches_mac_without_separator_or_case_differences(self):
        ip = "192.0.2.52"
        self.insert_global_tag(
            ip,
            "AA:BB:CC:DD:EE:03",
            device="Known device",
        )

        tags = db_utils.get_tags(
            ip,
            "aa-bb-cc-dd-ee-03",
            self.current_session_id,
        )

        self.assertEqual("Known device", tags["global"]["device"])

    def test_parser_reads_session_tags_using_session_id(self):
        ip = "192.0.2.53"
        self.insert_session_tag(self.old_session_id, ip, "device", "Old")
        self.insert_session_tag(self.current_session_id, ip, "device", "Current")

        with closing(sqlite3.connect(self.database_path)) as conn:
            result = parse2_nmap.get_existing_tags(
                conn.cursor(),
                self.current_session_id,
                ip,
            )

        self.assertEqual({"device": "Current"}, result)

    def test_parser_reads_global_tags_only_for_matching_mac(self):
        ip = "192.0.2.54"
        self.insert_global_tag(ip, "AA:BB:CC:DD:EE:04", device="Other host")
        self.insert_global_tag(ip, "AA:BB:CC:DD:EE:05", device="This host")

        with closing(sqlite3.connect(self.database_path)) as conn:
            result = parse2_nmap.get_existing_global_tags(
                conn.cursor(),
                ip,
                "aa-bb-cc-dd-ee-05",
            )

        self.assertEqual("This host", result["device"])

    def test_parser_does_not_reuse_global_tag_when_mac_is_different(self):
        ip = "192.0.2.55"
        self.insert_global_tag(ip, "AA:BB:CC:DD:EE:06", device="Other host")

        with closing(sqlite3.connect(self.database_path)) as conn:
            result = parse2_nmap.get_existing_global_tags(
                conn.cursor(),
                ip,
                "AA:BB:CC:DD:EE:07",
            )

        self.assertIsNone(result["device"])

    def test_set_tag_can_clear_one_field_without_deleting_the_other(self):
        ip = "192.0.2.56"
        mac = "AA:BB:CC:DD:EE:08"
        db_utils.set_tag(self.current_session_id, ip, mac, "device", "Workstation")
        db_utils.set_tag(self.current_session_id, ip, mac, "service", "Staff")
        db_utils.set_tag(self.current_session_id, ip, mac, "device", "")

        with closing(sqlite3.connect(self.database_path)) as conn:
            global_row = conn.execute(
                "SELECT device_tag, service_tag FROM global_tags WHERE ip = ?",
                (ip,),
            ).fetchone()
            local_rows = conn.execute(
                "SELECT tag_type, tag_value FROM tags WHERE session_id = ? AND ip = ?",
                (self.current_session_id, ip),
            ).fetchall()

        self.assertEqual(("", "Staff"), global_row)
        self.assertEqual([("service", "Staff")], local_rows)

    def test_set_tag_removes_empty_global_record_after_both_fields_are_cleared(self):
        ip = "192.0.2.57"
        mac = "AA:BB:CC:DD:EE:09"
        db_utils.set_tag(self.current_session_id, ip, mac, "device", "Laptop")
        db_utils.set_tag(self.current_session_id, ip, mac, "device", "")
        db_utils.set_tag(self.current_session_id, ip, mac, "service", "")

        with closing(sqlite3.connect(self.database_path)) as conn:
            global_count = conn.execute(
                "SELECT COUNT(*) FROM global_tags WHERE ip = ?",
                (ip,),
            ).fetchone()[0]

        self.assertEqual(0, global_count)

    def test_scan_detail_keeps_the_main_review_flow_free_of_secondary_panels(self):
        ip = "192.0.2.63"
        mac = "AA:BB:CC:DD:EE:17"
        self.insert_result(self.current_session_id, ip, mac, port=22)
        self.insert_result(self.current_session_id, ip, mac, port=443)

        response = self.client.get(f"/scan/{self.current_session_id}")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertNotIn("Most common open ports", page)
        self.assertNotIn("Most common open services", page)
        self.assertNotIn("Understand the risk indicator", page)
        self.assertNotIn("PROJECT RISK INDICATOR", page)
        self.assertNotIn('data-label="Risk"', page)
        self.assertNotIn('class="review-section"', page)
        self.assertIn("Manage saved tags", page)
        for label in ("Port", "Protocol", "State", "Service", "Details"):
            self.assertIn(f'data-label="{label}"', page)

    def test_scan_detail_does_not_display_global_tag_for_different_mac(self):
        ip = "192.0.2.58"
        self.insert_result(self.current_session_id, ip, "AA:BB:CC:DD:EE:10")
        self.insert_global_tag(ip, "AA:BB:CC:DD:EE:11", device="WRONG DEVICE LABEL")

        response = self.client.get(f"/scan/{self.current_session_id}")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertNotIn('value="WRONG DEVICE LABEL"', page)

    def test_tag_inventory_shows_multiple_mac_entries_for_same_ip(self):
        ip = "192.0.2.59"
        self.insert_global_tag(ip, "AA:BB:CC:DD:EE:12", device="First device")
        self.insert_global_tag(ip, "AA:BB:CC:DD:EE:13", device="Second device")

        response = self.client.get("/tag_inventory")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn("AA:BB:CC:DD:EE:12", page)
        self.assertIn("AA:BB:CC:DD:EE:13", page)

    def test_tag_inventory_can_update_entry_with_empty_mac(self):
        ip = "192.0.2.60"
        self.insert_global_tag(ip, "", device="Old IP-only tag")

        response = self.client.post(
            "/tag_inventory",
            data={
                "total_rows": "2",
                "original_ip_1": ip,
                "original_mac_1": "",
                "ip_1": ip,
                "mac_1": "",
                "device_tag_1": "Updated IP-only tag",
                "service_tag_1": "",
                "original_ip_2": "",
                "original_mac_2": "",
                "ip_2": "",
                "mac_2": "",
                "device_tag_2": "",
                "service_tag_2": "",
            },
        )

        self.assertEqual(302, response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            row = conn.execute(
                "SELECT device_tag FROM global_tags WHERE ip = ? AND mac_addr = ''",
                (ip,),
            ).fetchone()

        self.assertEqual(("Updated IP-only tag",), row)

    def test_scan_tag_form_can_clear_a_saved_field(self):
        ip = "192.0.2.61"
        mac = "AA:BB:CC:DD:EE:14"
        self.insert_result(self.current_session_id, ip, mac)
        self.insert_global_tag(ip, mac, device="Old label", service="Staff")
        self.insert_session_tag(self.current_session_id, ip, "device", "Old label")
        self.insert_session_tag(self.current_session_id, ip, "service", "Staff")

        response = self.client.post(
            f"/scan/{self.current_session_id}/set_tags",
            data={
                "ip": ip,
                "mac": mac,
                "device_tag": "",
                "service_tag": "Staff",
            },
        )

        self.assertEqual(302, response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            global_row = conn.execute(
                "SELECT device_tag, service_tag FROM global_tags WHERE ip = ? AND mac_addr = ?",
                (ip, mac),
            ).fetchone()
            local_rows = conn.execute(
                "SELECT tag_type, tag_value FROM tags WHERE session_id = ? AND ip = ? ORDER BY tag_type",
                (self.current_session_id, ip),
            ).fetchall()

        self.assertEqual(("", "Staff"), global_row)
        self.assertEqual([("service", "Staff")], local_rows)


    def test_get_tags_does_not_apply_ip_only_tag_when_scan_mac_is_ambiguous(self):
        ip = "192.0.2.62"
        self.insert_result(self.current_session_id, ip, "AA:BB:CC:DD:EE:15")
        self.insert_result(self.current_session_id, ip, "AA:BB:CC:DD:EE:16")
        self.insert_global_tag(ip, "", device="Ambiguous IP-only label")

        tags = db_utils.get_tags(ip, session_id=self.current_session_id)

        self.assertEqual("", tags["global"]["device"])

    def test_tag_route_rejects_mac_not_present_in_selected_scan(self):
        ip = "192.0.2.63"
        scanned_mac = "AA:BB:CC:DD:EE:17"
        unrelated_mac = "AA:BB:CC:DD:EE:18"
        self.insert_result(self.current_session_id, ip, scanned_mac)
        self.insert_global_tag(ip, unrelated_mac, device="Previous device label")

        response = self.client.post(
            f"/scan/{self.current_session_id}/set_tags",
            data={
                "ip": ip,
                "mac": unrelated_mac,
                "device_tag": "Attempted overwrite",
                "service_tag": "",
            },
        )

        self.assertEqual(302, response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            row = conn.execute(
                "SELECT device_tag FROM global_tags WHERE ip = ? AND mac_addr = ?",
                (ip, unrelated_mac),
            ).fetchone()

        self.assertEqual(("Previous device label",), row)


    def test_scan_detail_matches_ip_only_tag_when_scan_has_no_mac(self):
        ip = "192.0.2.64"
        self.insert_result(self.current_session_id, ip, "")
        self.insert_global_tag(ip, "", device="IP-only device label")

        response = self.client.get(f"/scan/{self.current_session_id}")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn('value="IP-only device label"', page)


    def test_tag_inventory_has_a_clear_empty_state(self):
        response = self.client.get("/tag_inventory")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn("No saved tags yet", page)
        self.assertIn("Add a tag entry", page)
        self.assertNotIn("Save All Changes", page)

    def test_tag_inventory_renders_saved_values_and_separates_add_form(self):
        self.insert_global_tag(
            "192.0.2.60",
            "AA:BB:CC:DD:EE:20",
            device="Lab server",
            service="Remote access",
        )

        response = self.client.get("/tag_inventory")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertIn('value="192.0.2.60"', page)
        self.assertIn('value="AA:BB:CC:DD:EE:20"', page)
        self.assertIn('value="Lab server"', page)
        self.assertIn('value="Remote access"', page)
        self.assertIn('id="new-tag-ip"', page)
        self.assertIn("Save changes", page)
        self.assertIn("Add entry", page)

    def test_tag_inventory_adds_a_new_entry(self):
        response = self.client.post(
            "/tag_inventory",
            data={
                "total_rows": "1",
                "ip_1": "192.0.2.61",
                "mac_1": "AA:BB:CC:DD:EE:21",
                "device_tag_1": "Test host",
                "service_tag_1": "Administration",
            },
        )

        self.assertEqual(302, response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            row = conn.execute(
                """
                SELECT mac_addr, device_tag, service_tag
                FROM global_tags
                WHERE ip = ?
                """,
                ("192.0.2.61",),
            ).fetchone()

        self.assertEqual(("AA:BB:CC:DD:EE:21", "Test host", "Administration"), row)

    def test_tag_inventory_removes_entry_when_both_labels_are_cleared(self):
        ip = "192.0.2.62"
        mac = "AA:BB:CC:DD:EE:22"
        self.insert_global_tag(ip, mac, device="Temporary label", service="Temporary service")

        response = self.client.post(
            "/tag_inventory",
            data={
                "total_rows": "1",
                "original_ip_1": ip,
                "original_mac_1": mac,
                "ip_1": ip,
                "mac_1": mac,
                "device_tag_1": "",
                "service_tag_1": "",
            },
        )

        self.assertEqual(302, response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM global_tags WHERE ip = ? AND mac_addr = ?",
                (ip, mac),
            ).fetchone()[0]

        self.assertEqual(0, count)

    def test_tag_inventory_rejects_malformed_row_count(self):
        response = self.client.post("/tag_inventory", data={"total_rows": "not-a-number"})

        self.assertEqual(302, response.status_code)
        with closing(sqlite3.connect(self.database_path)) as conn:
            count = conn.execute("SELECT COUNT(*) FROM global_tags").fetchone()[0]

        self.assertEqual(0, count)


    def _insert_tag_inventory_batch(self, count):
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.executemany(
                """
                INSERT INTO global_tags (ip, mac_addr, device_tag, service_tag)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (
                        f"198.51.100.{index}",
                        f"AA:BB:CC:DD:EE:{index:02X}",
                        f"Device {index:03d}",
                        "Operations",
                    )
                    for index in range(1, count + 1)
                ],
            )

    def test_tag_inventory_paginates_large_tag_lists_in_groups_of_50(self):
        self._insert_tag_inventory_batch(55)

        first_page = self.client.get("/tag_inventory")
        self.assertEqual(200, first_page.status_code)
        first_html = first_page.get_data(as_text=True)
        self.assertEqual(50, first_html.count('data-label="IP address"'))
        self.assertIn("Page 1 of 2", first_html)
        self.assertIn("198.51.100.1", first_html)

        second_page = self.client.get("/tag_inventory?page=2")
        self.assertEqual(200, second_page.status_code)
        second_html = second_page.get_data(as_text=True)
        self.assertEqual(5, second_html.count('data-label="IP address"'))
        self.assertIn("Page 2 of 2", second_html)
        self.assertIn("198.51.100.55", second_html)

    def test_tag_inventory_search_covers_entries_on_all_pages(self):
        self._insert_tag_inventory_batch(55)

        response = self.client.get("/tag_inventory?q=Device+055")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        page_text = " ".join(page.split())
        self.assertIn('value="Device 055"', page)
        self.assertIn("matching entry", page_text)
        self.assertNotIn('value="Device 001"', page)

    def test_tag_inventory_update_preserves_search_and_page(self):
        self._insert_tag_inventory_batch(55)
        with closing(sqlite3.connect(self.database_path)) as conn:
            ip, mac, _device, _service = conn.execute(
                """
                SELECT ip, mac_addr, device_tag, service_tag
                FROM global_tags
                ORDER BY ip, mac_addr
                LIMIT 1 OFFSET 50
                """
            ).fetchone()

        response = self.client.post(
            "/tag_inventory",
            data={
                "total_rows": "1",
                "return_page": "2",
                "return_query": "Device",
                "form_action": "update",
                "original_ip_1": ip,
                "original_mac_1": mac,
                "original_device_tag_1": "Device 001",
                "original_service_tag_1": "Operations",
                "ip_1": ip,
                "mac_1": mac,
                "device_tag_1": "Updated device label",
                "service_tag_1": "Operations",
            },
        )

        self.assertEqual(302, response.status_code)
        self.assertIn("page=2", response.headers["Location"])
        self.assertIn("q=Device", response.headers["Location"])

        with closing(sqlite3.connect(self.database_path)) as conn:
            updated = conn.execute(
                "SELECT device_tag FROM global_tags WHERE ip = ? AND mac_addr = ?",
                (ip, mac),
            ).fetchone()
        self.assertEqual(("Updated device label",), updated)

    def test_tag_inventory_rejects_more_rows_than_one_page(self):
        response = self.client.post(
            "/tag_inventory",
            data={
                "total_rows": "51",
                "return_page": "2",
                "return_query": "",
            },
        )

        self.assertEqual(302, response.status_code)
        self.assertIn("page=2", response.headers["Location"])
        with closing(sqlite3.connect(self.database_path)) as conn:
            self.assertEqual(0, conn.execute("SELECT COUNT(*) FROM global_tags").fetchone()[0])

    def test_tag_inventory_clamps_an_out_of_range_page(self):
        self._insert_tag_inventory_batch(55)

        response = self.client.get("/tag_inventory?page=99")

        self.assertEqual(200, response.status_code)
        page = response.get_data(as_text=True)
        self.assertEqual(5, page.count('data-label="IP address"'))
        self.assertIn("Page 2 of 2", page)


if __name__ == "__main__":
    unittest.main()
