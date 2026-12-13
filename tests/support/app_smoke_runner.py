"""Run a local-only HTTP smoke test against the real Flask development server."""

import http.client
import json
import os
from pathlib import Path
from collections import Counter
from html.parser import HTMLParser
import socket
import sqlite3
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import urlopen


class HtmlIdCollector(HTMLParser):
    """Collect element IDs to detect duplicate identifiers in rendered HTML."""

    def __init__(self):
        super().__init__()
        self.ids = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == "id" and value:
                self.ids.append(value)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: app_smoke_runner.py <sample-nmap.xml>")

    project_root = Path(__file__).resolve().parents[2]
    fixture_path = Path(sys.argv[1]).resolve()
    require(fixture_path.is_file(), f"XML fixture not found: {fixture_path}")

    database_path = Path(os.environ["PORTSCOPE_DATABASE_PATH"])
    upload_folder = Path(os.environ["PORTSCOPE_UPLOAD_FOLDER"])
    log_folder = Path(os.environ["PORTSCOPE_LOG_DIR"])

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    server_environment = os.environ.copy()
    server_environment["PORTSCOPE_PORT"] = str(port)
    server = subprocess.Popen(
        [sys.executable, str(project_root / "run.py")],
        cwd=Path.cwd(),
        env=server_environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 20
        last_error = None
        while time.monotonic() < deadline:
            if server.poll() is not None:
                stdout, stderr = server.communicate()
                raise RuntimeError(
                    "PortScope exited before becoming ready.\n"
                    f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}"
                )
            try:
                with urlopen(base_url + "/", timeout=2) as response:
                    homepage_status = response.status
                    homepage = response.read().decode("utf-8", errors="replace")
                break
            except (URLError, TimeoutError, OSError) as exc:
                last_error = exc
                time.sleep(0.2)
        else:
            raise RuntimeError(f"PortScope did not start within 20 seconds: {last_error}")

        require(homepage_status == 200, f"Homepage returned HTTP {homepage_status}")
        require("PortScope" in homepage, "PortScope branding was not rendered")
        require("in clear view." in homepage, "Refined workspace heading was not rendered")
        require("Import scan data" in homepage, "XML import panel was not rendered")
        require("Saved sessions" in homepage, "Saved sessions panel was not rendered")
        history_position = homepage.find('class="studio-panel studio-sessions-panel"')
        import_position = homepage.find('class="studio-panel studio-import-panel"')
        require(history_position >= 0 and import_position >= 0 and history_position < import_position,
                "Dashboard reading and keyboard order should place saved sessions before XML import")
        require("portscope-refresh.css" in homepage, "Shared visual refresh stylesheet was not linked")
        require("No scan sessions yet" in homepage, "Dashboard empty state was not rendered")
        with sqlite3.connect(database_path) as initial_database:
            initial_sessions = initial_database.execute(
                "SELECT COUNT(*) FROM scan_sessions"
            ).fetchone()[0]
            initial_results = initial_database.execute(
                "SELECT COUNT(*) FROM scan_results"
            ).fetchone()[0]
            initial_upload_records = initial_database.execute(
                "SELECT COUNT(*) FROM uploads"
            ).fetchone()[0]
        initial_upload_files = (
            sum(1 for item in upload_folder.iterdir() if item.is_file())
            if upload_folder.exists() else 0
        )
        require(initial_sessions == 0, "A fresh workspace must not contain saved scan sessions")
        require(initial_results == 0, "A fresh workspace must not contain imported scan results")
        require(initial_upload_records == 0, "A fresh workspace must not contain upload-history records")
        require(initial_upload_files == 0, "A fresh workspace must not contain preloaded XML files")
        require("Download sample XML" in homepage, "Sample XML download link was not rendered")
        require("studio-stat-card" in homepage, "Dashboard summary cards were not rendered")
        require("studio-dashboard-grid" in homepage, "New dashboard grid was not rendered")
        require("studio-import-panel" in homepage, "Dashboard import panel was not rendered")
        require("studio-sessions-panel" in homepage, "Dashboard session panel was not rendered")
        require("studio-hero" in homepage, "New studio hero was not rendered")
        require("class=\"ui-icon " in homepage, "Embedded SVG icons were not rendered")
        require("bootstrap-icons" not in homepage, "External icon font dependency is still present")
        require("NMAP XML WORKSPACE" in homepage, "Application shell descriptor was not rendered")
        require("My network" not in homepage, "Removed network registry is still linked")
        require("Live scanning" not in homepage, "Live scan controls are still shown")

        id_collector = HtmlIdCollector()
        id_collector.feed(homepage)
        duplicate_ids = sorted(key for key, count in Counter(id_collector.ids).items() if count > 1)
        require(not duplicate_ids, f"Dashboard contains duplicate HTML IDs: {duplicate_ids}")

        with urlopen(base_url + "/static/css/portscope.css", timeout=5) as css_response:
            css_status = css_response.status
            css_content_type = css_response.headers.get_content_type()
            css_content = css_response.read().decode("utf-8", errors="replace")
        require(css_status == 200, f"PortScope stylesheet returned HTTP {css_status}")
        require(css_content_type == "text/css", f"Unexpected stylesheet content type: {css_content_type}")
        require("--ink" in css_content and "--surface" in css_content, "PortScope stylesheet design tokens were not served")
        require(".summary-card" in css_content and ".host-card" in css_content,
                "Dashboard summary or device-card styles were not served")
        require(".dashboard-content-grid" in css_content and ".workspace-history-panel" in css_content,
                "Compact dashboard layout styles were not served")
        require(".compare-host-card" in css_content and ".history-table-wrap" in css_content,
                "Responsive comparison or history styles were not served")
        require(".detail-compare-grid" in css_content and ".script-comparison-grid" in css_content,
                "Detailed port comparison styles were not served")

        with urlopen(base_url + "/static/css/portscope-refresh.css", timeout=5) as refresh_css_response:
            refresh_css_status = refresh_css_response.status
            refresh_css_content_type = refresh_css_response.headers.get_content_type()
            refresh_css_content = refresh_css_response.read().decode("utf-8", errors="replace")
        require(refresh_css_status == 200, f"Visual refresh stylesheet returned HTTP {refresh_css_status}")
        require(refresh_css_content_type == "text/css",
                f"Unexpected visual refresh stylesheet content type: {refresh_css_content_type}")
        require("--canvas" in refresh_css_content and ".workspace-history-panel" in refresh_css_content,
                "Shared visual refresh design tokens or dashboard styles were not served")
        require("@media (prefers-reduced-motion: reduce)" in refresh_css_content,
                "Reduced-motion accessibility styles were not served")

        with urlopen(base_url + "/static/css/portscope-studio.css", timeout=5) as studio_css_response:
            studio_css_status = studio_css_response.status
            studio_css_content_type = studio_css_response.headers.get_content_type()
            studio_css_content = studio_css_response.read().decode("utf-8", errors="replace")
        require(studio_css_status == 200, f"Studio stylesheet returned HTTP {studio_css_status}")
        require(studio_css_content_type == "text/css",
                f"Unexpected studio stylesheet content type: {studio_css_content_type}")
        require(".studio-sidebar" in studio_css_content and ".studio-hero" in studio_css_content,
                "New sidebar or hero styles were not served")
        require("@media (max-width: 940px)" in studio_css_content,
                "Responsive studio navigation styles were not served")
        require("@media (prefers-reduced-motion: reduce)" in studio_css_content,
                "Studio reduced-motion accessibility styles were not served")

        with urlopen(base_url + "/static/css/portscope-control-room.css", timeout=5) as control_room_response:
            control_room_status = control_room_response.status
            control_room_content_type = control_room_response.headers.get_content_type()
            control_room_content = control_room_response.read().decode("utf-8", errors="replace")
        require(control_room_status == 200, f"Control Room stylesheet returned HTTP {control_room_status}")
        require(control_room_content_type == "text/css",
                f"Unexpected Control Room stylesheet content type: {control_room_content_type}")
        require(".studio-hero-art { display: none !important; }" in control_room_content,
                "Decorative hero artwork should not consume dashboard workspace")
        require("@media (max-width: 760px)" in control_room_content,
                "Control Room responsive layout styles were not served")
        require("@media (prefers-reduced-motion: reduce)" in control_room_content,
                "Control Room reduced-motion accessibility styles were not served")

        with urlopen(base_url + "/static/sample_nmap.xml", timeout=5) as sample_response:
            sample_status = sample_response.status
            sample_content_type = sample_response.headers.get_content_type()
            sample_content = sample_response.read().decode("utf-8", errors="replace")
        require(sample_status == 200, f"Sample XML returned HTTP {sample_status}")
        require(
            sample_content_type in ("application/xml", "text/xml"),
            f"Unexpected sample XML content type: {sample_content_type}",
        )
        require(
            "<nmaprun" in sample_content and "192.0.2.10" in sample_content,
            "Sample XML content is incomplete",
        )

        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        connection.request("GET", "/compare")
        empty_compare_response = connection.getresponse()
        empty_compare_status = empty_compare_response.status
        empty_compare_html = empty_compare_response.read().decode("utf-8", errors="replace")
        require(empty_compare_status == 200, f"Empty comparison form returned HTTP {empty_compare_status}")
        require("No scan sessions to compare yet" in empty_compare_html, "Zero-session comparison state was not rendered")

        for method, path in (
            ("POST", "/run_scan"),
            ("GET", "/scan_progress/example.txt"),
            ("GET", "/my_network"),
            ("GET", "/undo_preview"),
            ("GET", "/export/1.pdf"),
        ):
            connection.request(method, path)
            removed_response = connection.getresponse()
            removed_status = removed_response.status
            removed_response.read()
            require(removed_status == 404, f"Removed route {path} returned HTTP {removed_status}")

        boundary = "----PortScopeIntegrationBoundary"
        xml_content = fixture_path.read_bytes()
        # Add the textbook's Telnet example to this isolated HTTP fixture only.
        # The downloadable sample_nmap.xml remains unchanged for normal users.
        telnet_fixture = b"""
      <port protocol="tcp" portid="23">
        <state state="open" reason="fixture-only" />
        <service name="telnet" />
      </port>
"""
        ports_end = b"    </ports>"
        require(ports_end in xml_content, "Book-port fixture insertion point was not found")
        xml_content = xml_content.replace(ports_end, telnet_fixture + ports_end, 1)
        require(b'portid="23"' in xml_content and b'name="telnet"' in xml_content,
                "Isolated Telnet fixture was not constructed")
        prefix = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="xmlfile"; filename="scan_integration.xml"\r\n'
            "Content-Type: application/xml\r\n\r\n"
        ).encode("utf-8")
        suffix = f"\r\n--{boundary}--\r\n".encode("utf-8")
        body = prefix + xml_content + suffix

        connection.request(
            "POST",
            "/upload",
            body=body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Content-Length": str(len(body)),
            },
        )
        upload_response = connection.getresponse()
        upload_status = upload_response.status
        redirect_location = upload_response.getheader("Location")
        upload_response.read()
        require(upload_status == 302, f"XML upload returned HTTP {upload_status}")
        require(
            redirect_location and redirect_location.startswith("/scan/"),
            f"Unexpected upload redirect: {redirect_location}",
        )

        connection.request("GET", redirect_location)
        detail_response = connection.getresponse()
        detail_status = detail_response.status
        detail_html = detail_response.read().decode("utf-8", errors="replace")
        require(detail_status == 200, f"Imported scan detail page returned HTTP {detail_status}")
        require("192.0.2.10" in detail_html, "Imported host was not rendered on the detail page")
        require("OpenSSH" in detail_html, "Imported service metadata was not rendered")
        require("Security review" in detail_html, "Security review panel was not rendered")
        require("Telnet service is open" in detail_html,
                "Open Telnet service was not reported as a security finding")
        require("Chapter 4, pp. 230–231" in detail_html and "Chapter 8, p. 479" in detail_html,
                "Security finding did not show its textbook basis")
        require("This is a service-exposure observation" in detail_html,
                "Security finding did not explain its limitations")
        require("Port reference" in detail_html and "Telnet remote login" in detail_html,
                "Textbook-aligned Telnet port reference was not rendered")
        require("TEXTBOOK CASE PROJECT 3-1" in detail_html,
                "Service reference did not identify its textbook context")
        require("A port assignment is a reference" in detail_html,
                "Service reference must distinguish registered ports from confirmed services")
        require("PortScope" in detail_html, "Scan detail page did not use PortScope branding")
        require("Understand the risk indicator" in detail_html, "Risk methodology explanation was not rendered")
        require("Devices" in detail_html, "Device grouping was not rendered")
        require("Ports and services" in detail_html, "Port details were not rendered")
        require('<summary class="host-card-header"' in detail_html,
                "Device cards are not collapsible")
        require('class="host-card host-card-refined" open' in detail_html,
                "The first device card should be expanded by default")
        require(detail_html.count('class="host-card host-card-refined"') >= 2,
                "The smoke fixture should render both device cards")
        require("Not scored" in detail_html, "Non-open port rows were not marked as not scored")
        require("/static/css/portscope.css" in detail_html, "Scan detail page did not load PortScope styles")
        require('aria-current="page"' in detail_html, "Shared navigation did not mark the active section")
        require("No individual port records" in detail_html, "Host-only device record was not kept visible")

        connection.request("GET", f"/logs/{redirect_location.rsplit('/', 1)[-1]}")
        log_response = connection.getresponse()
        log_html = log_response.read().decode("utf-8", errors="replace")
        require(log_response.status == 200, f"Scan log page returned HTTP {log_response.status}")
        require("Scan log" in log_html, "Scan log page heading was not rendered")

        connection.request("GET", "/tag_inventory")
        tag_inventory_response = connection.getresponse()
        tag_inventory_status = tag_inventory_response.status
        tag_inventory_html = tag_inventory_response.read().decode("utf-8", errors="replace")
        require(tag_inventory_status == 200, f"Tag inventory returned HTTP {tag_inventory_status}")
        require("Saved entries" in tag_inventory_html, "Tag inventory did not render the saved entries section")
        require('value="192.0.2.10"' in tag_inventory_html, "Imported IP tag was not shown in the inventory")
        require('value="Linux Server"' in tag_inventory_html, "Suggested device tag was not saved to the inventory")
        require('value="Remote Access"' in tag_inventory_html, "Suggested service tag was not saved to the inventory")
        require("Add a tag entry" in tag_inventory_html, "Separate tag add form was not rendered")

        connection.request("GET", "/compare")
        one_scan_compare_response = connection.getresponse()
        one_scan_compare_html = one_scan_compare_response.read().decode("utf-8", errors="replace")
        require(one_scan_compare_response.status == 200, f"One-scan comparison form returned HTTP {one_scan_compare_response.status}")
        require("One scan session is available" in one_scan_compare_html, "One-session comparison state was not rendered")
        require("Select two scans" not in one_scan_compare_html, "Comparison form was shown without two sessions")

        first_session_id = int(redirect_location.rsplit("/", 1)[-1])
        changed_xml = xml_content.replace(b"9.6p1", b"9.7p1")
        require(changed_xml != xml_content, "Comparison fixture did not contain the expected version marker")
        second_boundary = "----PortScopeComparisonBoundary"
        second_prefix = (
            f"--{second_boundary}\r\n"
            'Content-Disposition: form-data; name="xmlfile"; filename="scan_comparison.xml"\r\n'
            "Content-Type: application/xml\r\n\r\n"
        ).encode("utf-8")
        second_suffix = f"\r\n--{second_boundary}--\r\n".encode("utf-8")
        second_body = second_prefix + changed_xml + second_suffix
        connection.request(
            "POST",
            "/upload",
            body=second_body,
            headers={
                "Content-Type": f"multipart/form-data; boundary={second_boundary}",
                "Content-Length": str(len(second_body)),
            },
        )
        second_upload_response = connection.getresponse()
        second_upload_status = second_upload_response.status
        second_redirect = second_upload_response.getheader("Location")
        second_upload_response.read()
        require(second_upload_status == 302, f"Second XML upload returned HTTP {second_upload_status}")
        require(
            second_redirect and second_redirect.startswith("/scan/"),
            f"Unexpected second upload redirect: {second_redirect}",
        )
        second_session_id = int(second_redirect.rsplit("/", 1)[-1])
        require(second_session_id != first_session_id, "Second XML upload reused the first session ID")

        connection.request("GET", "/compare")
        two_scan_compare_response = connection.getresponse()
        two_scan_compare_html = two_scan_compare_response.read().decode("utf-8", errors="replace")
        require(two_scan_compare_response.status == 200, "Two-session comparison form did not return HTTP 200")
        require("Select two scans" in two_scan_compare_html, "Comparison form was not rendered for two sessions")

        compare_path = (
            f"/compare/view?old_id={first_session_id}&new_id={second_session_id}"
        )
        connection.request("GET", compare_path)
        comparison_response = connection.getresponse()
        comparison_status = comparison_response.status
        comparison_html = comparison_response.read().decode("utf-8", errors="replace")
        require(comparison_status == 200, f"Comparison results returned HTTP {comparison_status}")
        require("Comparison results" in comparison_html, "Comparison result heading was not rendered")
        require("9.6p1" in comparison_html and "9.7p1" in comparison_html,
                "Changed service versions were not shown side by side")
        require("Changed devices" in comparison_html, "Changed-device section was not rendered")

        full_info_path = (
            f"/compare/full_info?old_id={first_session_id}&new_id={second_session_id}"
            "&ip=192.0.2.10&port=22&protocol=tcp"
        )
        connection.request("GET", full_info_path)
        full_info_response = connection.getresponse()
        full_info_status = full_info_response.status
        full_info_html = full_info_response.read().decode("utf-8", errors="replace")
        require(full_info_status == 200, f"Full port comparison returned HTTP {full_info_status}")
        require("Port 22/TCP" in full_info_html, "Full port comparison heading was not rendered")
        require("9.6p1" in full_info_html and "9.7p1" in full_info_html,
                "Full port comparison did not show both service versions")
        connection.close()

        require(database_path.is_file(), "Configured database file was not created")
        require(upload_folder.is_dir(), "Configured upload folder was not created")
        require(log_folder.is_dir(), "Configured application log folder was not created")

        with sqlite3.connect(database_path) as database:
            sessions = database.execute(
                "SELECT id, scan_type, xml_path FROM scan_sessions"
            ).fetchall()
            result_count = database.execute(
                "SELECT COUNT(*) FROM scan_results"
            ).fetchone()[0]
            session_result_count = database.execute(
                "SELECT COUNT(*) FROM scan_results WHERE session_id = ?",
                (sessions[0][0],),
            ).fetchone()[0]
            upload_count = database.execute(
                "SELECT COUNT(*) FROM uploads"
            ).fetchone()[0]
            tag_count = database.execute(
                "SELECT COUNT(*) FROM tags"
            ).fetchone()[0]

        require(len(sessions) == 2, f"Expected two imported scan sessions, found {len(sessions)}")
        session_id, scan_type, xml_path = sessions[0]
        require(scan_type == "integration", f"Unexpected scan type: {scan_type}")
        require(result_count == 6, f"Expected six imported host rows across two sessions, found {result_count}")
        require(upload_count == 2, f"Expected two upload records, found {upload_count}")
        require(tag_count >= 1, "Parser did not create any suggested tags")
        require(Path(xml_path).is_file(), "Database XML path does not exist")
        require(
            Path(xml_path).parent.resolve() == upload_folder.resolve(),
            "Uploaded XML was not saved in the configured upload folder",
        )
        require(
            not (Path.cwd() / "nmap_results.db").exists(),
            "A second database was created in the server working directory",
        )

        print(
            "PORTSCOPE_SMOKE_OK "
            + json.dumps(
                {
                    "homepage_http": homepage_status,
                    "initial_scan_sessions": initial_sessions,
                    "initial_scan_results": initial_results,
                    "initial_upload_records": initial_upload_records,
                    "initial_upload_files": initial_upload_files,
                    "stylesheet_http": css_status,
                    "stylesheet_content_type": css_content_type,
                    "refresh_stylesheet_http": refresh_css_status,
                    "refresh_stylesheet_content_type": refresh_css_content_type,
                    "studio_stylesheet_http": studio_css_status,
                    "studio_stylesheet_content_type": studio_css_content_type,
                    "control_room_stylesheet_http": control_room_status,
                    "control_room_stylesheet_content_type": control_room_content_type,
                    "sample_xml_http": sample_status,
                    "sample_xml_content_type": sample_content_type,
                    "duplicate_html_ids": len(duplicate_ids),
                    "excluded_routes_http": 404,
                    "upload_http": upload_status,
                    "detail_http": detail_status,
                    "tag_inventory_http": tag_inventory_status,
                    "comparison_http": comparison_status,
                    "full_port_comparison_http": full_info_status,
                    "scan_sessions": len(sessions),
                    "scan_log_http": log_response.status,
                    "empty_compare_http": empty_compare_status,
                    "session_id": session_id,
                    "scan_type": scan_type,
                    "imported_result_rows": session_result_count,
                    "total_imported_result_rows": result_count,
                    "upload_records": upload_count,
                    "tags": tag_count,
                    "database_path": str(database_path),
                },
                sort_keys=True,
            )
        )
    finally:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


if __name__ == "__main__":
    main()
