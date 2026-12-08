# app/routes/scans.py
# ---------------------
#  View, tag, export, and analyze individual scan sessions
# ---------------------

from flask import Blueprint, render_template, request, redirect, flash, url_for, Response, make_response, jsonify
from app.utils.db_utils import (
    get_scan_details, get_scan_summary, compute_diff, get_tags, set_tag,
    get_scan_summaries, get_hosts_and_ports, normalize_mac
)
from app.utils.risk_utils import compute_host_risk_and_reasons, compute_row_risk_score
from app.config import DB_PATH
from app.utils.tag_suggestions import suggest_tags
from app.utils.custom_logging import export_logger
import sqlite3
import csv
import os
import logging
from logging.handlers import RotatingFileHandler
from io import StringIO
from datetime import datetime 

bp = Blueprint("scans", __name__)


def _resolve_scan_mac(session_id, ip, submitted_mac=None, mac_was_submitted=False):
    """Resolve a MAC only when it belongs unambiguously to this session/IP."""
    conn = sqlite3.connect(DB_PATH)
    try:
        rows = conn.execute(
            """
            SELECT DISTINCT COALESCE(mac_addr, '')
            FROM scan_results
            WHERE session_id = ? AND ip = ?
            """,
            (session_id, ip),
        ).fetchall()
    finally:
        conn.close()

    available = {}
    for (stored_mac,) in rows:
        available.setdefault(normalize_mac(stored_mac), stored_mac or "")

    if mac_was_submitted:
        key = normalize_mac(submitted_mac)
        return available.get(key)

    if len(available) == 1:
        return next(iter(available.values()))
    return None


# ---------------------
#  Scan Detail View
# ---------------------
@bp.route("/scan/<int:session_id>")
def scan_detail(session_id):
    """Show scan results with global tags matched to the device MAC."""
    ip_filter = request.args.get("ip")
    port_filter = request.args.get("port")
    service_filter = request.args.get("service")
    device_tag_filter = request.args.get("device_tag", "").lower()
    service_tag_filter = request.args.get("service_tag", "").lower()

    details = get_scan_details(session_id, ip_filter, port_filter, service_filter)
    summary = get_scan_summary(session_id)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT ip, SUM(risk_score) AS total_risk
        FROM scan_results
        WHERE session_id = ?
        GROUP BY ip
        ORDER BY total_risk DESC
        LIMIT 1
        """,
        (session_id,),
    )
    row = cursor.fetchone()
    highest_ip, highest_score = row if row else (None, None)

    cursor.execute(
        """
        SELECT ip, SUM(risk_score)
        FROM scan_results
        WHERE session_id = ?
        GROUP BY ip
        """,
        (session_id,),
    )
    risk_by_host = dict(cursor.fetchall())

    cursor.execute(
        """
        SELECT ip, port, service, risk_score
        FROM scan_results
        WHERE session_id = ? AND state = 'open'
        """,
        (session_id,),
    )
    rows = cursor.fetchall()
    risk_reasons_by_host = {}
    for ip, port, service, score in rows:
        reason = f"Port {port}, Service '{service}', Score: {score}"
        risk_reasons_by_host.setdefault(ip, []).append(reason)

    cursor.execute("SELECT ip, mac_addr, status FROM user_network")
    trusted_hosts_raw = cursor.fetchall()
    trusted_status = {
        (ip, normalize_mac(mac)): status
        for ip, mac, status in trusted_hosts_raw
    }

    status_by_ip_mac = {}
    for row in details:
        ip = row[0]
        mac_addr = normalize_mac(row[10])
        status = trusted_status.get((ip, mac_addr))
        if status:
            status_by_ip_mac[(ip, mac_addr)] = status

    # Each device is keyed by (IP, normalized MAC), not IP alone. This prevents
    # a historical tag for a different MAC that reused an address from leaking
    # into the current scan detail page.
    tags = {}
    all_device_tags = set()
    all_service_tags = set()
    for row in details:
        ip, _, port, _, service, _, _, os_match, *_rest, risk_score = row
        raw_mac = row[10] or ""
        device_key = (ip, normalize_mac(raw_mac))

        if device_key not in tags:
            tag_data = get_tags(ip, raw_mac, session_id)
            suggested_device, suggested_service = suggest_tags(
                ip, port, service, row[11], os_match
            )
            tags[device_key] = {
                "global": tag_data["global"],
                "suggested": {
                    "device": tag_data["suggested"]["device"] or suggested_device,
                    "service": tag_data["suggested"]["service"] or suggested_service,
                },
            }

        global_tag = tags[device_key]["global"]
        if global_tag["device"]:
            all_device_tags.add(global_tag["device"])
        if global_tag["service"]:
            all_service_tags.add(global_tag["service"])

    if device_tag_filter or service_tag_filter:
        filtered_details = []
        for row in details:
            device_key = (row[0], normalize_mac(row[10]))
            tag = tags.get(device_key, {})
            device_tag = tag.get("global", {}).get("device", "").lower()
            service_tag = tag.get("global", {}).get("service", "").lower()
            if device_tag_filter and device_tag_filter not in device_tag:
                continue
            if service_tag_filter and service_tag_filter not in service_tag:
                continue
            filtered_details.append(row)
        details = filtered_details

    cursor.execute(
        "SELECT timestamp, scan_type FROM scan_sessions WHERE id = ?",
        (session_id,),
    )
    row = cursor.fetchone()
    conn.close()
    timestamp, scan_type = row if row else ("Unknown", "Unknown")

    port_counts = {}
    service_counts = {}
    for row in details:
        port = row[2]
        service = row[4]
        port_counts[port] = port_counts.get(port, 0) + 1
        service_counts[service] = service_counts.get(service, 0) + 1

    return render_template(
        "scan_detail.html",
        session_id=session_id,
        timestamp=timestamp,
        scan_type=scan_type,
        details=details,
        summary=summary,
        filters={
            "ip": ip_filter,
            "port": port_filter,
            "service": service_filter,
            "device_tag": request.args.get("device_tag", ""),
            "service_tag": request.args.get("service_tag", ""),
        },
        risk_by_host=risk_by_host,
        risk_reasons_by_host=risk_reasons_by_host,
        highest_ip=highest_ip,
        highest_score=highest_score,
        tags=tags,
        port_labels=[str(port) for port in port_counts],
        port_counts=list(port_counts.values()),
        service_labels=list(service_counts),
        service_counts=list(service_counts.values()),
        all_device_tags=sorted(all_device_tags),
        all_service_tags=sorted(all_service_tags),
        trusted_status=status_by_ip_mac,
    )


# ---------------------
# Apply Suggested Tags
# ---------------------
@bp.route("/apply_suggested_tags/<int:session_id>", methods=["POST"])
def apply_suggested_tags(session_id):
    ip = (request.form.get("ip") or "").strip()
    suggested_device = (request.form.get("suggested_device") or "").strip()
    suggested_service = (request.form.get("suggested_service") or "").strip()

    if not ip:
        flash("IP address is required", "danger")
        return redirect(url_for("scans.scan_detail", session_id=session_id))

    mac = _resolve_scan_mac(
        session_id,
        ip,
        request.form.get("mac", ""),
        "mac" in request.form,
    )
    if mac is None:
        flash("The selected device was not found uniquely in this scan", "warning")
        return redirect(url_for("scans.scan_detail", session_id=session_id))

    if suggested_device:
        set_tag(session_id, ip, mac, "device", suggested_device)
    if suggested_service:
        set_tag(session_id, ip, mac, "service", suggested_service)

    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({
            "success": True,
            "ip": ip,
            "mac": mac,
            "device_tag": suggested_device,
            "service_tag": suggested_service,
            "message": f"Tags updated for {ip} ({mac})",
        })

    flash(f"Tags updated for {ip} ({mac or 'N/A'})", "success")
    return redirect(url_for("scans.scan_detail", session_id=session_id))


# ---------------------
#  Update Tags
# ---------------------
@bp.route("/scan/<int:session_id>/set_tags", methods=["POST"])
def set_tags_route(session_id):
    """Update or clear tags for a device that belongs to this scan session."""
    ip = (request.form.get("ip") or "").strip()
    if not ip:
        flash("IP address is required", "danger")
        return redirect(url_for("scans.scan_detail", session_id=session_id))

    mac = _resolve_scan_mac(
        session_id,
        ip,
        request.form.get("mac", ""),
        "mac" in request.form,
    )
    if mac is None:
        flash("The selected device was not found uniquely in this scan", "warning")
        return redirect(url_for("scans.scan_detail", session_id=session_id))

    updated = False
    if "device_tag" in request.form:
        set_tag(session_id, ip, mac, "device", request.form.get("device_tag", ""))
        updated = True
    if "service_tag" in request.form:
        set_tag(session_id, ip, mac, "service", request.form.get("service_tag", ""))
        updated = True

    if not updated:
        flash("No tag fields were submitted", "warning")
    else:
        flash(f"Tags updated for {ip} ({mac or 'N/A'})", "success")
    return redirect(url_for("scans.scan_detail", session_id=session_id))


# ---------------------
#  Export to PDF
# ---------------------
@bp.route("/export/<int:session_id>.pdf")
def export_pdf(session_id):
    export_logger.info(f"Starting export for session {session_id}")

    try:
        # Load the native PDF renderer only when PDF export is requested. This
        # keeps the dashboard and XML-import workflow usable when the optional
        # Pango runtime is not installed (a common Windows setup difference).
        try:
            from weasyprint import HTML
        except (ImportError, OSError) as dependency_error:
            export_logger.warning(
                "PDF export is unavailable because WeasyPrint could not load its native runtime: %s",
                dependency_error,
            )
            return (
                "PDF export is unavailable because WeasyPrint's native Pango runtime "
                "could not be loaded. See docs/WINDOWS_SETUP.md for setup instructions.",
                503,
                {"Content-Type": "text/plain; charset=utf-8"},
            )

        #  Get current timestamp
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        filename_ts = datetime.now().strftime("%Y%m%d-%H%M")

        #  Query scan result rows with global tags and risk score
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT 
                    r.ip, r.hostname, r.mac_addr, r.vendor, r.protocol, r.port,
                    r.state, r.service, r.product, r.version, r.os, r.cpe,
                    r.uptime, r.last_boot, r.script,
                    COALESCE(gt.device_tag, '') AS device_tag,
                    COALESCE(gt.service_tag, '') AS service_tag,
                    COALESCE(r.risk_score, 0) as risk_score
                FROM scan_results r
                LEFT JOIN global_tags gt ON r.ip = gt.ip
                WHERE r.session_id = ?
                ORDER BY r.ip, r.port
            """, (session_id,))
            rows = cursor.fetchall()

        export_logger.info(f"Retrieved {len(rows)} rows for session {session_id}")

        #  Render HTML with timestamp for PDF
        rendered = render_template(
            "export_pdf.html",
            session_id=session_id,
            rows=rows,
            datetime_now=timestamp
        )
        export_logger.info("HTML rendered for PDF export")

        #  Generate PDF
        pdf = HTML(string=rendered).write_pdf()
        export_logger.info("✅ PDF generation complete")

        #  Serve PDF with timestamped filename
        response = make_response(pdf)
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = (
            f'attachment; filename=scan_{session_id}_{filename_ts}.pdf'
        )
        return response

    except Exception as e:
        export_logger.exception(f"❌ PDF export failed for session {session_id}: {e}")
        flash("An error occurred while exporting the PDF.", "danger")
        return redirect(url_for("scans.scan_detail", session_id=session_id))

# ---------------------
#  View Log File
# ---------------------
@bp.route("/logs/<int:session_id>")
def view_logs(session_id):
    """
    Render the full Nmap log file used for a scan session.
    Falls back to DB log_text if the .txt file no longer exists.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT log_path, log_text FROM scan_sessions WHERE id = ?", (session_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return "Log data not found", 404

    log_path, log_text = row

    if log_path and os.path.exists(log_path):
        try:
            with open(log_path, "r", encoding="utf-8") as f:
                log_content = f.read()
        except Exception as e:
            log_content = log_text or f"⚠️ Failed to read log file: {e}"
    elif log_text:
        log_content = log_text
    else:
        log_content = "⚠️ Log file not found and no log text available."

    return render_template("view_logs.html", log_content=log_content, session_id=session_id)

