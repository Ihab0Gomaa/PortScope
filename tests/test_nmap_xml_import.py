"""Regression tests for importing Nmap XML into an isolated SQLite database."""

import os

# app.config requires a secret at import time. This value is test-only and is
# never used by a deployed PortScope instance.
os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

import shutil
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path

from app import config
from app.utils import db_utils, parse2_nmap


class NmapXmlImportTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_root = Path(self.temp_dir.name)
        self.database_path = self.temp_root / "isolated-test.db"

        self.original_parser_db_path = parse2_nmap.DB_PATH
        self.original_utils_db_path = db_utils.DB_PATH
        parse2_nmap.DB_PATH = str(self.database_path)
        db_utils.DB_PATH = str(self.database_path)
        db_utils.init_db()

        self.original_cwd = os.getcwd()
        self.alternate_cwd = self.temp_root / "different-working-directory"
        self.alternate_cwd.mkdir()

    def tearDown(self):
        os.chdir(self.original_cwd)
        parse2_nmap.DB_PATH = self.original_parser_db_path
        db_utils.DB_PATH = self.original_utils_db_path
        self.temp_dir.cleanup()

    def test_parser_uses_the_application_database_configuration(self):
        self.assertEqual(self.original_parser_db_path, config.DB_PATH)

    def test_imports_hosts_ports_and_metadata_outside_project_working_directory(self):
        source = Path(__file__).resolve().parents[1] / "app" / "static" / "sample_nmap.xml"
        xml_path = self.temp_root / "scan_quick_20261208T070000.xml"
        shutil.copyfile(source, xml_path)

        os.chdir(self.alternate_cwd)
        try:
            session_id = parse2_nmap.parse_and_insert(str(xml_path))
        finally:
            os.chdir(self.original_cwd)

        self.assertIsInstance(session_id, int)
        self.assertFalse((self.alternate_cwd / "nmap_results.db").exists())

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            session = conn.execute(
                "SELECT timestamp, scan_type FROM scan_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
            self.assertEqual(("2026-12-08 07:00:00", "quick"), session)

            rows = conn.execute(
                """
                SELECT ip, protocol, port, state, service, product, version,
                       os, cpe, uptime, last_boot, script, risk_score
                FROM scan_results
                WHERE session_id = ?
                ORDER BY ip, port
                """,
                (session_id,),
            ).fetchall()

            self.assertEqual(2, len(rows))
            by_ip = {row[0]: row for row in rows}

            ssh = by_ip["192.0.2.10"]
            self.assertEqual(
                (
                    "192.0.2.10",
                    "tcp",
                    22,
                    "open",
                    "ssh",
                    "OpenSSH",
                    "9.6p1",
                    "Linux 6.x",
                    "cpe:/o:linux:linux_kernel",
                    "86400",
                    "2026-12-07T07:00:00+00:00",
                    "sample fixture output",
                    5,
                ),
                ssh,
            )

            no_ports = by_ip["192.0.2.20"]
            self.assertIsNone(no_ports[2])
            self.assertEqual("filtered", no_ports[3])
            self.assertEqual("All ports filtered or closed", no_ports[4])

            tags = conn.execute(
                """
                SELECT tag_type, tag_value
                FROM tags
                WHERE session_id = ? AND ip = ?
                ORDER BY tag_type
                """,
                (session_id, "192.0.2.10"),
            ).fetchall()
            self.assertEqual(
                [("device", "Linux Server"), ("service", "Remote Access")],
                tags,
            )

            imported_ips = {
                row[0]
                for row in conn.execute(
                    "SELECT DISTINCT ip FROM scan_results WHERE session_id = ?",
                    (session_id,),
                )
            }
            self.assertNotIn("192.0.2.99", imported_ips)

    def test_parser_uses_timestamp_before_generated_uuid_suffix(self):
        source = Path(__file__).resolve().parents[1] / "app" / "static" / "sample_nmap.xml"
        xml_path = self.temp_root / "scan_security_export_20261208T205900_a1b2c3d4e5.xml"
        shutil.copyfile(source, xml_path)

        session_id = parse2_nmap.parse_and_insert(str(xml_path))

        with closing(sqlite3.connect(self.database_path)) as conn:
            metadata = conn.execute(
                "SELECT timestamp, scan_type FROM scan_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()

        self.assertEqual(("2026-12-08 20:59:00", "security"), metadata)

    def test_scaninfo_metadata_takes_priority_over_generated_filename(self):
        xml_path = self.temp_root / "uploaded_export_20261208T070000_a1b2c3d4e5.xml"
        xml_path.write_text(
            """<nmaprun>
              <scaninfo type="syn" protocol="tcp" numservices="1" services="22" />
              <host>
                <status state="up" />
                <address addr="192.0.2.41" addrtype="ipv4" />
                <ports />
              </host>
            </nmaprun>""",
            encoding="utf-8",
        )

        session_id = parse2_nmap.parse_and_insert(str(xml_path))
        with closing(sqlite3.connect(self.database_path)) as conn:
            scan_type = conn.execute(
                "SELECT scan_type FROM scan_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()[0]

        self.assertEqual("syn", scan_type)

    def test_original_nmap_startstr_takes_priority_over_upload_filename_date(self):
        source = Path(__file__).resolve().parent / "fixtures" / "nmap_2025.xml"
        xml_path = self.temp_root / "uploaded_export_20261215T011500_deadbeef.xml"
        shutil.copyfile(source, xml_path)

        session_id = parse2_nmap.parse_and_insert(str(xml_path))

        with closing(sqlite3.connect(self.database_path)) as conn:
            timestamp, scan_type = conn.execute(
                "SELECT timestamp, scan_type FROM scan_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
            distinct_hosts = conn.execute(
                "SELECT COUNT(DISTINCT ip) FROM scan_results WHERE session_id = ?",
                (session_id,),
            ).fetchone()[0]
            open_ports = conn.execute(
                """
                SELECT COUNT(*) FROM scan_results
                WHERE session_id = ? AND port IS NOT NULL AND state = 'open'
                """,
                (session_id,),
            ).fetchone()[0]

        self.assertEqual("2025-11-18 09:09:38", timestamp)
        self.assertEqual("syn", scan_type)
        self.assertEqual(3, distinct_hosts)
        self.assertEqual(4, open_ports)

    def test_mixed_scaninfo_types_are_recorded_as_mixed(self):
        xml_path = self.temp_root / "uploaded_export.xml"
        xml_path.write_text(
            """<nmaprun>
              <scaninfo type="syn" protocol="tcp" numservices="1" services="22" />
              <scaninfo type="udp" protocol="udp" numservices="1" services="53" />
            </nmaprun>""",
            encoding="utf-8",
        )

        session_id = parse2_nmap.parse_and_insert(str(xml_path))
        with closing(sqlite3.connect(self.database_path)) as conn:
            scan_type = conn.execute(
                "SELECT scan_type FROM scan_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()[0]

        self.assertEqual("mixed", scan_type)

    def test_ipv6_addresses_are_preserved_and_ipv4_remains_preferred(self):
        xml_path = self.temp_root / "ipv6-scan.xml"
        xml_path.write_text(
            """<nmaprun>
              <host>
                <status state="up" />
                <address addr="2001:db8::10" addrtype="ipv6" />
                <ports />
              </host>
              <host>
                <status state="up" />
                <address addr="2001:db8::20" addrtype="ipv6" />
                <address addr="192.0.2.42" addrtype="ipv4" />
                <ports />
              </host>
            </nmaprun>""",
            encoding="utf-8",
        )

        session_id = parse2_nmap.parse_and_insert(str(xml_path))
        with closing(sqlite3.connect(self.database_path)) as conn:
            addresses = {
                row[0]
                for row in conn.execute(
                    "SELECT DISTINCT ip FROM scan_results WHERE session_id = ?",
                    (session_id,),
                )
            }

        self.assertEqual({"2001:db8::10", "192.0.2.42"}, addresses)
        self.assertNotIn("unknown", addresses)

    def test_device_summaries_count_distinct_normalized_mac_identities(self):
        xml_path = self.temp_root / "shared-ip-devices.xml"
        xml_path.write_text(
            """<nmaprun>
              <host>
                <status state="up" />
                <address addr="192.0.2.43" addrtype="ipv4" />
                <address addr="AA:BB:CC:DD:EE:01" addrtype="mac" />
                <ports><port protocol="tcp" portid="22"><state state="open" /><service name="ssh" /></port></ports>
              </host>
              <host>
                <status state="up" />
                <address addr="192.0.2.43" addrtype="ipv4" />
                <address addr="aa-bb-cc-dd-ee-01" addrtype="mac" />
                <ports><port protocol="tcp" portid="80"><state state="open" /><service name="http" /></port></ports>
              </host>
              <host>
                <status state="up" />
                <address addr="192.0.2.43" addrtype="ipv4" />
                <address addr="AA:BB:CC:DD:EE:02" addrtype="mac" />
                <ports><port protocol="tcp" portid="443"><state state="open" /><service name="https" /></port></ports>
              </host>
            </nmaprun>""",
            encoding="utf-8",
        )

        session_id = parse2_nmap.parse_and_insert(str(xml_path))
        summary = db_utils.get_scan_summary(session_id)
        session_metrics = db_utils.get_session_metrics([session_id])
        dashboard_summary = db_utils.get_dashboard_summary([session_id])

        self.assertEqual(2, summary["total_hosts"])
        self.assertEqual(2, session_metrics[session_id]["hosts"])
        self.assertEqual(2, dashboard_summary["host_records"])
        self.assertEqual(3, summary["open_ports"])

    def test_summary_excludes_host_only_fallback_from_services_and_dashboard_counts(self):
        source = Path(__file__).resolve().parents[1] / "app" / "static" / "sample_nmap.xml"
        first_session = parse2_nmap.parse_and_insert(str(source))
        second_session = parse2_nmap.parse_and_insert(str(source))

        session_summary = db_utils.get_scan_summary(first_session)
        self.assertEqual(1, session_summary["unique_services"])
        self.assertEqual([("ssh", 1)], session_summary["top_services"])

        dashboard_summary = db_utils.get_dashboard_summary([first_session, second_session])
        self.assertEqual(
            {
                "sessions": 2,
                "host_records": 4,
                "port_records": 2,
                "open_ports": 2,
            },
            dashboard_summary,
        )

    def test_scan_summary_top_ports_and_services_include_only_open_records(self):
        xml_path = self.temp_root / "mixed-port-states.xml"
        xml_path.write_text(
            """<nmaprun>
              <host>
                <status state="up" />
                <address addr="192.0.2.31" addrtype="ipv4" />
                <ports>
                  <port protocol="tcp" portid="22">
                    <state state="open" />
                    <service name="ssh" />
                  </port>
                  <port protocol="tcp" portid="23">
                    <state state="closed" />
                    <service name="telnet" />
                  </port>
                  <port protocol="tcp" portid="80">
                    <state state="open" />
                    <service name="http" />
                  </port>
                </ports>
              </host>
            </nmaprun>""",
            encoding="utf-8",
        )

        session_id = parse2_nmap.parse_and_insert(str(xml_path))
        summary = db_utils.get_scan_summary(session_id)

        self.assertEqual({(22, 1), (80, 1)}, set(summary["top_ports"]))
        self.assertEqual({("ssh", 1), ("http", 1)}, set(summary["top_services"]))

    def test_non_open_ports_receive_zero_risk_score(self):
        xml_path = self.temp_root / "closed-port.xml"
        xml_path.write_text(
            """<nmaprun>
              <host>
                <status state="up" />
                <address addr="192.0.2.30" addrtype="ipv4" />
                <ports>
                  <port protocol="tcp" portid="23">
                    <state state="closed" />
                    <service name="telnet" />
                  </port>
                </ports>
              </host>
            </nmaprun>""",
            encoding="utf-8",
        )

        session_id = parse2_nmap.parse_and_insert(str(xml_path))
        with closing(sqlite3.connect(self.database_path)) as conn:
            row = conn.execute(
                "SELECT state, risk_score FROM scan_results WHERE session_id = ?",
                (session_id,),
            ).fetchone()

        self.assertEqual(("closed", 0), row)

    def test_malformed_xml_does_not_create_a_scan_session(self):
        malformed_path = self.temp_root / "scan_custom_20261208T070001.xml"
        malformed_path.write_text("<nmaprun><host>", encoding="utf-8")

        session_id = parse2_nmap.parse_and_insert(str(malformed_path))
        self.assertIsNone(session_id)

        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            session_count = conn.execute(
                "SELECT COUNT(*) FROM scan_sessions"
            ).fetchone()[0]
        self.assertEqual(0, session_count)


if __name__ == "__main__":
    unittest.main()
