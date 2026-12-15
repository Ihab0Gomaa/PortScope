"""Run a local-only HTTP smoke test against the real Flask development server."""

import http.client
import json
import os
import re
from pathlib import Path
from collections import Counter
from html.parser import HTMLParser
import socket
import sqlite3
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.parse import urlencode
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


def require_app_shell(html, current_href):
    """Ensure every route uses the same local shell and correct active navigation."""
    require('<aside class="app-sidebar"' in html, "CourseFinder-style workspace sidebar was not rendered")
    require('<nav class="primary-navigation"' in html, "Primary navigation was not rendered")
    require('<div class="app-content-shell">' in html, "Main content shell was not rendered")
    require(html.count('aria-current="page"') == 1, "Exactly one navigation item must be marked current")
    active_link = re.compile(
        r'<a class="primary-navigation-link is-current"[^>]*href="'
        + re.escape(current_href)
        + r'"[^>]*aria-current="page"',
        re.DOTALL,
    )
    require(active_link.search(html) is not None,
            f"Primary navigation did not mark {current_href} as current")
    require("/static/css/portscope-interface.css" in html,
            "The new local interface stylesheet was not linked")
    require("/static/js/portscope.js" in html,
            "The local application script was not linked")
    require("studio-sidebar" not in html, "A legacy sidebar is still rendered")
    require("cdn.jsdelivr.net" not in html, "A third-party CDN dependency remains in the page shell")
    require("fonts.googleapis.com" not in html, "An external font dependency remains in the page shell")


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
                    homepage_csp = response.headers.get("Content-Security-Policy", "")
                    homepage = response.read().decode("utf-8", errors="replace")
                break
            except (URLError, TimeoutError, OSError) as exc:
                last_error = exc
                time.sleep(0.2)
        else:
            raise RuntimeError(f"PortScope did not start within 20 seconds: {last_error}")

        require(homepage_status == 200, f"Homepage returned HTTP {homepage_status}")
        require_app_shell(homepage, "/")
        require('<span>Tags</span>' not in homepage, "Tags should not be a primary navigation item")
        require("default-src 'self'" in homepage_csp, "Content security policy is missing")
        require("cdn.jsdelivr.net" not in homepage_csp, "Content security policy still allows the removed CDN")
        require("PortScope" in homepage, "PortScope branding was not rendered")
        require("Your scan workspace" in homepage, "Workspace heading was not rendered")
        require("Start with a scan snapshot." in homepage, "Dedicated first-run message was not rendered")
        require('class="first-run-workspace"' in homepage, "Fresh-workspace layout was not rendered")
        require('class="xml-import-form xml-import-form--first-run"' in homepage,
                "First-run XML import control was not rendered")
        require('id="import-panel"' in homepage, "Header import link has no first-run target")
        require("Download the sample XML" in homepage, "Optional sample download was not rendered")
        require("workspace-summary" not in homepage, "Zero-value workspace metrics should be hidden")
        require("Saved sessions" not in homepage, "Empty history table should not be rendered for a fresh workspace")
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
        require("first-run-points" in homepage, "First-run usage guidance was not rendered")
        require('class="ui-icon ' in homepage, "Embedded SVG icons were not rendered")
        require("bootstrap-icons" not in homepage, "External icon font dependency is still present")
        require("cdn.jsdelivr.net" not in homepage, "A third-party CDN dependency remains in the page shell")
        require("LOCAL SCAN REVIEW" in homepage, "Application descriptor was not rendered")
        require("LOCAL WORKSPACE" in homepage, "Sidebar local workspace status was not rendered")
        require("sidebar-import-link" not in homepage,
                "Sidebar import shortcut should not duplicate the Overview import form")
        require("My network" not in homepage, "Removed network registry is still linked")
        require("Live scanning" not in homepage, "Live scan controls are still shown")

        id_collector = HtmlIdCollector()
        id_collector.feed(homepage)
        duplicate_ids = sorted(key for key, count in Counter(id_collector.ids).items() if count > 1)
        require(not duplicate_ids, f"Dashboard contains duplicate HTML IDs: {duplicate_ids}")

        with urlopen(base_url + "/static/css/portscope-interface.css", timeout=5) as css_response:
            css_status = css_response.status
            css_content_type = css_response.headers.get_content_type()
            css_content = css_response.read().decode("utf-8", errors="replace")
        require(css_status == 200, f"PortScope interface stylesheet returned HTTP {css_status}")
        require(css_content_type == "text/css", f"Unexpected stylesheet content type: {css_content_type}")
        require("color-scheme: light;" in css_content,
                "CourseFinder-style light mode must be the default")
        require("--cf-primary: #1d4ed8;" in css_content
                and "--cf-canvas: #f1f4f8;" in css_content
                and "--cf-surface: #ffffff;" in css_content,
                "CourseFinder light palette tokens were not served")
        require(".app-sidebar" in css_content
                and ".sidebar-import-link" in css_content
                and ".app-sidebar-footer" in css_content,
                "CourseFinder-style sidebar or local workspace footer styles are missing")
        require(
            "body.app-shell .app-main .scan-page .page-intro h1" in css_content
            and "body.app-shell .app-main .scan-page .summary-metric > strong" in css_content,
            "Scan detail headings and metric numbers do not have light-theme specificity fixes",
        )
        require(
            "body.app-shell .app-main .scan-page details.filter-panel > summary" in css_content
            and "body.app-shell .app-main .scan-page .device-section details.device-card[open] > summary.device-card-summary" in css_content,
            "Scan detail filters and expanded device cards do not have light-theme specificity fixes",
        )
        require(
            "body.app-shell .app-main .scan-page .device-section .device-card table.port-data-table tbody tr" in css_content,
            "Scan detail port rows do not have a specific light-theme surface rule",
        )
        require(
            "body.app-shell .app-sidebar .primary-navigation-link.is-current" in css_content,
            "Sidebar active navigation does not use the CourseFinder light selection style",
        )
        require(
            "body.app-shell .app-main .device-card[open] > summary.device-card-summary" in css_content,
            "Expanded device cards do not have the light surface rule",
        )
        require(
            "body.app-shell .app-main .device-card table.port-data-table tbody tr:hover" in css_content,
            "Port table rows do not have the light hover rule",
        )
        require(
            "body.app-shell .app-main .workspace-overview .workspace-summary > article" in css_content,
            "Overview metrics do not use the shared light workspace style",
        )
        require(".comparison-empty-panel--guided" in css_content,
                "Guided comparison workspace styles were not served")
        require(
            "body.app-shell .app-main .workspace-overview .workspace-summary > article" in css_content
            and "--cf-surface: #ffffff;" in css_content,
            "Overview summary tiles do not use the CourseFinder light surface",
        )
        require(
            "body.app-shell .app-main .workspace-overview .xml-file-browse" in css_content,
            "Overview file picker browse control is missing the dark theme override",
        )
        require(
            "body.app-shell .app-main .workspace-overview .workspace-filter > summary" in css_content,
            "Overview filter control is missing the dark theme override",
        )
        require(
            "body.app-shell .app-main .workspace-overview .workspace-delete-action" in css_content,
            "Overview delete action is missing the dark theme override",
        )
        require(".first-run-workspace" in css_content and ".workspace-summary" in css_content,
                "Empty-state or populated-workspace styles were not served")
        require(".device-card" in css_content, "Scan-review styles were not served")
        require(".changed-device-card" in css_content and ".tag-library-panel" in css_content,
                "Comparison or tag-library styles were not served")
        require(".log-reader-panel" in css_content,
                "Scan log reader styles were not served")
        require(".workspace-maintenance-menu" in css_content and ".workspace-reset-action" in css_content,
                "Explicit workspace reset controls were not styled")
        compact_import_selector = ".xml-import-form--compact > .action-button.action-button-primary"
        require(compact_import_selector in css_content,
                "Compact XML import button sizing was not served")
        compact_import_rule = css_content.split(compact_import_selector, 1)[1].split("}", 1)[0]
        require("width: auto" in compact_import_rule and "min-width: 145px" in compact_import_rule,
                "Compact XML import button must not cover the file picker")
        require("@media (max-width: 760px)" in css_content,
                "Responsive interface styles were not served")
        require(
            ".workspace-table td::before" in css_content
            and ".port-data-table td::before" in css_content
            and ".change-data-table td::before" in css_content,
            "Responsive table labels were not served",
        )
        require("@media (prefers-reduced-motion: reduce)" in css_content,
                "Reduced-motion accessibility styles were not served")

        with urlopen(base_url + "/static/js/portscope.js", timeout=5) as script_response:
            script_status = script_response.status
            script_content_type = script_response.headers.get_content_type()
            script_content = script_response.read().decode("utf-8", errors="replace")
        require(script_status == 200, f"Local application script returned HTTP {script_status}")
        require(script_content_type in ("text/javascript", "application/javascript"),
                f"Unexpected application script content type: {script_content_type}")
        require(
                "data-dismiss-flash" in script_content
                and "savedTagsForm" in script_content
                and "beforeunload" in script_content,
                "Local application interactions were not served",
            )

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
        require_app_shell(empty_compare_html, "/compare")
        require("No scan sessions to compare yet" in empty_compare_html, "Zero-session comparison state was not rendered")
        require("comparison-empty-panel--guided" in empty_compare_html,
                "Zero-session comparison guidance layout was not rendered")
        require("Import XML" in empty_compare_html,
                "Comparison empty state has no direct import action")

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

        # The session timestamp is the original scan time; uploads.upload_time
        # remains the separate import time shown in the workspace history.
        uploaded_session_id = int(redirect_location.rsplit("/", 1)[-1])
        with sqlite3.connect(database_path) as date_connection:
            date_connection.execute(
                "UPDATE scan_sessions SET timestamp = ? WHERE id = ?",
                ("2025-11-18 09:09:38", uploaded_session_id),
            )

        connection.request("GET", redirect_location)
        detail_response = connection.getresponse()
        detail_status = detail_response.status
        detail_html = detail_response.read().decode("utf-8", errors="replace")
        require(detail_status == 200, f"Imported scan detail page returned HTTP {detail_status}")
        require_app_shell(detail_html, "/")
        require("192.0.2.10" in detail_html, "Imported host was not rendered on the detail page")
        require("OpenSSH" in detail_html, "Imported service metadata was not rendered")
        require("Security review" not in detail_html, "Secondary security review panel should stay out of the main workflow")
        require("Telnet service is open" not in detail_html, "Rule-based findings should stay out of the simplified detail page")
        require("Port reference" in detail_html and "Telnet remote login" in detail_html,
                "Textbook-aligned Telnet port reference was not rendered")
        require("TEXTBOOK CASE PROJECT 3-1" in detail_html,
                "Service reference did not identify its textbook context")
        require("A port assignment is a reference" in detail_html,
                "Service reference must distinguish registered ports from confirmed services")
        require("PortScope" in detail_html, "Scan detail page did not use PortScope branding")
        require("Original Nmap scan date" in detail_html,
                "Original scan timestamp was not shown separately from import time")
        require("Nov 18, 2025" in detail_html,
                "Original scan date was not rendered in the scan details heading")
        require("Understand the risk indicator" not in detail_html, "Custom risk heuristic should stay out of the simplified detail page")
        require("PROJECT RISK INDICATOR" not in detail_html and "data-label=\"Risk\"" not in detail_html,
                "Risk labels should stay out of the main device and port tables")
        require("Devices" in detail_html, "Device grouping was not rendered")
        require("Ports and services" in detail_html, "Port details were not rendered")
        require("Manage saved tags" in detail_html, "Secondary tag library access was not rendered")
        require("View log" not in detail_html, "Log access should stay out of the main scan review flow")
        require('<summary class="device-card-summary"' in detail_html,
                "New device cards are not collapsible")
        require('class="device-card" open' in detail_html,
                "The first device card should be expanded by default")
        require(detail_html.count('class="device-card"') >= 2,
                "The smoke fixture should render both device cards")
        require("Not scored" not in detail_html, "The simplified page should not display heuristic scoring labels")
        require("/static/css/portscope-interface.css" in detail_html, "Scan detail page did not load the interface stylesheet")
        require('aria-current="page"' in detail_html, "Shared navigation did not mark the active section")
        require("No individual port records" in detail_html, "Host-only device record was not kept visible")

        connection.request("GET", "/")
        populated_homepage_response = connection.getresponse()
        populated_homepage_status = populated_homepage_response.status
        populated_homepage_html = populated_homepage_response.read().decode("utf-8", errors="replace")
        require(populated_homepage_status == 200, "Populated workspace overview did not return HTTP 200")
        require_app_shell(populated_homepage_html, "/")
        require("Saved sessions" in populated_homepage_html, "Saved session history was not rendered")
        require("workspace-summary" in populated_homepage_html, "Populated workspace summary was not rendered")
        require("workspace-import-strip" in populated_homepage_html, "Compact import strip was not rendered")
        require('class="workspace-table"' in populated_homepage_html, "Populated session table was not rendered")
        require("nmap" in populated_homepage_html or "integration" in populated_homepage_html,
                "Imported session type was not visible in workspace history")
        require("first-run-workspace" not in populated_homepage_html,
                "First-run state remained visible after importing a session")
        require('value="integration"' in populated_homepage_html,
                "The filter options did not include the imported scan type")

        connection.request("GET", "/?scan_type=integration")
        filtered_homepage_response = connection.getresponse()
        filtered_homepage_status = filtered_homepage_response.status
        filtered_homepage_html = filtered_homepage_response.read().decode("utf-8", errors="replace")
        require(filtered_homepage_status == 200, "Filtered session history did not return HTTP 200")
        require('value="integration" selected' in filtered_homepage_html,
                "The selected scan type was not retained in the filter")

        connection.request("GET", "/?scan_type=no-matching-session")
        no_match_response = connection.getresponse()
        no_match_status = no_match_response.status
        no_match_html = no_match_response.read().decode("utf-8", errors="replace")
        require(no_match_status == 200, "No-match session filter did not return HTTP 200")
        require("No saved sessions match these filters." in no_match_html,
                "An empty filter result was not distinguished from a fresh workspace")
        require("first-run-workspace" not in no_match_html,
                "A user with saved sessions was incorrectly shown first-run onboarding")
        require("1 saved session" in no_match_html,
                "The no-match state did not retain the true workspace session count")
        require('value="integration"' in no_match_html,
                "Available scan-type filters disappeared when the selected filter had no matches")

        connection.request("GET", f"/logs/{redirect_location.rsplit('/', 1)[-1]}")
        log_response = connection.getresponse()
        log_html = log_response.read().decode("utf-8", errors="replace")
        require(log_response.status == 200, f"Scan log page returned HTTP {log_response.status}")
        require_app_shell(log_html, "/")
        require("Scan log" in log_html, "Scan log page heading was not rendered")

        connection.request("GET", "/tag_inventory")
        tag_inventory_response = connection.getresponse()
        tag_inventory_status = tag_inventory_response.status
        tag_inventory_html = tag_inventory_response.read().decode("utf-8", errors="replace")
        require(tag_inventory_status == 200, f"Tag inventory returned HTTP {tag_inventory_status}")
        require_app_shell(tag_inventory_html, "/")
        require("Saved entries" in tag_inventory_html, "Tag inventory did not render the saved entries section")
        require('value="192.0.2.10"' in tag_inventory_html, "Imported IP tag was not shown in the inventory")
        require('value="Linux Server"' in tag_inventory_html, "Suggested device tag was not saved to the inventory")
        require('value="Remote Access"' in tag_inventory_html, "Suggested service tag was not saved to the inventory")
        require("Add a tag entry" in tag_inventory_html, "Separate tag add form was not rendered")

        connection.request("GET", "/compare")
        one_scan_compare_response = connection.getresponse()
        one_scan_compare_html = one_scan_compare_response.read().decode("utf-8", errors="replace")
        require(one_scan_compare_response.status == 200, f"One-scan comparison form returned HTTP {one_scan_compare_response.status}")
        require_app_shell(one_scan_compare_html, "/compare")
        require("One scan session is available" in one_scan_compare_html, "One-session comparison state was not rendered")
        require("comparison-empty-panel--guided" in one_scan_compare_html,
                "One-session comparison guidance layout was not rendered")
        require("Import XML" in one_scan_compare_html,
                "One-session comparison state has no direct import action")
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
        require_app_shell(two_scan_compare_html, "/compare")
        require("Choose your two snapshots" in two_scan_compare_html, "Comparison form was not rendered for two sessions")

        compare_path = (
            f"/compare/view?old_id={first_session_id}&new_id={second_session_id}"
        )
        connection.request("GET", compare_path)
        comparison_response = connection.getresponse()
        comparison_status = comparison_response.status
        comparison_html = comparison_response.read().decode("utf-8", errors="replace")
        require(comparison_status == 200, f"Comparison results returned HTTP {comparison_status}")
        require_app_shell(comparison_html, "/compare")
        require("Comparison results" in comparison_html, "Comparison result heading was not rendered")
        require("Workspace options" in populated_homepage_html,
                "Populated workspace does not expose the explicit reset option")
        require("9.6p1" in comparison_html and "9.7p1" in comparison_html,
                "Changed service versions were not shown side by side")
        require("Changed devices" in comparison_html, "Changed-device section was not rendered")
        require("How comparison works" in comparison_html,
                "Comparison explanation should remain available in a collapsed disclosure")

        full_info_path = (
            f"/compare/full_info?old_id={first_session_id}&new_id={second_session_id}"
            "&ip=192.0.2.10&port=22&protocol=tcp"
        )
        connection.request("GET", full_info_path)
        full_info_response = connection.getresponse()
        full_info_status = full_info_response.status
        full_info_html = full_info_response.read().decode("utf-8", errors="replace")
        require(full_info_status == 200, f"Full port comparison returned HTTP {full_info_status}")
        require_app_shell(full_info_html, "/compare")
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

        reset_connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        reset_body = urlencode({"confirm_workspace_reset": "CLEAR_PORTSCOPE"})
        reset_connection.request(
            "POST",
            "/workspace/reset",
            body=reset_body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        reset_response = reset_connection.getresponse()
        reset_status = reset_response.status
        reset_response.read()
        require(reset_status == 302, f"Workspace reset returned HTTP {reset_status}")

        reset_connection.request("GET", "/")
        reset_homepage_response = reset_connection.getresponse()
        reset_homepage_status = reset_homepage_response.status
        reset_homepage_html = reset_homepage_response.read().decode("utf-8", errors="replace")
        require(reset_homepage_status == 200, "Reset workspace homepage did not return HTTP 200")
        require_app_shell(reset_homepage_html, "/")
        require('class="first-run-workspace"' in reset_homepage_html,
                "Reset workspace did not return to the first-run state")
        require("workspace-summary" not in reset_homepage_html,
                "Workspace summary remained visible after a full reset")
        require("Workspace options" not in reset_homepage_html,
                "Reset option remained visible after the workspace was cleared")

        reset_connection.request("GET", "/tag_inventory")
        reset_tags_response = reset_connection.getresponse()
        reset_tag_inventory_status = reset_tags_response.status
        reset_tag_inventory_html = reset_tags_response.read().decode("utf-8", errors="replace")
        require(reset_tag_inventory_status == 200,
                f"Tag inventory after reset returned HTTP {reset_tag_inventory_status}")
        require("No saved tags yet" in reset_tag_inventory_html,
                "Global tags remained visible after the workspace reset")
        reset_connection.close()

        with sqlite3.connect(database_path) as database:
            remaining_counts = {
                table: database.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                for table in ("scan_sessions", "scan_results", "tags", "uploads", "global_tags")
            }
        require(not any(remaining_counts.values()),
                f"Workspace reset left database records behind: {remaining_counts}")
        require(Path(xml_path).is_file(),
                "Workspace reset should preserve the original imported XML file")

        print(
            "PORTSCOPE_SMOKE_OK "
            + json.dumps(
                {
                    "homepage_http": homepage_status,
                    "populated_homepage_http": populated_homepage_status,
                    "initial_scan_sessions": initial_sessions,
                    "initial_scan_results": initial_results,
                    "initial_upload_records": initial_upload_records,
                    "initial_upload_files": initial_upload_files,
                    "stylesheet_http": css_status,
                    "stylesheet_content_type": css_content_type,
                    "application_script_http": script_status,
                    "application_script_content_type": script_content_type,
                    "sample_xml_http": sample_status,
                    "sample_xml_content_type": sample_content_type,
                    "duplicate_html_ids": len(duplicate_ids),
                    "excluded_routes_http": 404,
                    "upload_http": upload_status,
                    "detail_http": detail_status,
                    "tag_inventory_http": tag_inventory_status,
                    "comparison_http": comparison_status,
                    "full_port_comparison_http": full_info_status,
                    "workspace_reset_http": reset_status,
                    "reset_homepage_http": reset_homepage_status,
                    "reset_tag_inventory_http": reset_tag_inventory_status,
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
