from contextlib import closing

from flask import Blueprint, render_template, request, redirect, flash, url_for
from werkzeug.exceptions import RequestEntityTooLarge
from app.utils.db_utils import get_scan_summaries, get_dashboard_summary, get_session_metrics
from app.config import DB_PATH, UPLOAD_FOLDER
from app.services.scan_import import (
    DuplicateScanXml,
    ImportValidationError,
    ParserExecutionError,
    UploadHistoryError,
    import_nmap_xml,
)
import sqlite3
import logging
from app.utils import custom_logging

bp = Blueprint("core", __name__)


@bp.app_errorhandler(RequestEntityTooLarge)
def handle_oversized_request(_error):
    """Keep oversized uploads inside the normal local workspace flow."""
    flash("The upload request is too large. XML files must be 10 MB or smaller.", "danger")
    return redirect(url_for("core.index"))

@bp.route("/")
def index():
    """Show the imported scan history."""
    scan_type = request.args.get("scan_type")
    timestamp = request.args.get("timestamp")
    all_scans = get_scan_summaries()
    scans = get_scan_summaries(scan_type=scan_type, timestamp=timestamp)
    summary = get_dashboard_summary(scan[0] for scan in all_scans)
    scan_metrics = get_session_metrics(scan[0] for scan in scans)
    with closing(sqlite3.connect(DB_PATH, timeout=10.0)) as conn:
        workspace_has_data = any(
            conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
            for table in ("scan_sessions", "scan_results", "tags", "uploads", "global_tags")
        )
    return render_template(
        "index.html",
        scans=scans,
        all_scans=all_scans,
        summary=summary,
        scan_metrics=scan_metrics,
        workspace_has_sessions=bool(all_scans),
        workspace_has_data=workspace_has_data,
    )


@bp.route("/workspace/reset", methods=["POST"])
def reset_workspace():
    """Clear all saved workspace records while preserving original local files."""
    if request.form.get("confirm_workspace_reset") != "CLEAR_PORTSCOPE":
        flash("Workspace reset was not confirmed. No data was changed.", "warning")
        return redirect(url_for("core.index"))

    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    try:
        cursor = conn.cursor()
        cursor.execute("BEGIN IMMEDIATE")
        counts = {
            table: cursor.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("scan_sessions", "scan_results", "tags", "uploads", "global_tags")
        }

        cursor.execute("DELETE FROM scan_results")
        cursor.execute("DELETE FROM tags")
        cursor.execute("DELETE FROM uploads")
        cursor.execute("DELETE FROM global_tags")
        cursor.execute("DELETE FROM scan_sessions")
        conn.commit()

        flash(
            "Workspace reset complete. Saved sessions, results, upload history, "
            "and device/service tags were cleared. Original XML and log files remain on this computer.",
            "success",
        )
        logging.info("PortScope workspace reset completed: %s", counts)
    except sqlite3.Error:
        conn.rollback()
        logging.exception("Failed to reset the PortScope workspace")
        flash("The workspace could not be reset. No partial changes were kept.", "danger")
    finally:
        conn.close()

    return redirect(url_for("core.index"))


@bp.route("/delete/<int:session_id>", methods=["POST"])
def delete_scan(session_id):
    """Delete one scan session and its database records without an undo snapshot."""
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    try:
        cursor = conn.cursor()
        cursor.execute("BEGIN IMMEDIATE")
        exists = cursor.execute(
            "SELECT 1 FROM scan_sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
        if not exists:
            conn.rollback()
            flash("The selected scan session no longer exists.", "warning")
            return redirect(url_for("core.index"))

        cursor.execute("DELETE FROM scan_results WHERE session_id = ?", (session_id,))
        cursor.execute("DELETE FROM tags WHERE session_id = ?", (session_id,))
        cursor.execute("DELETE FROM uploads WHERE session_id = ?", (session_id,))
        cursor.execute("DELETE FROM scan_sessions WHERE id = ?", (session_id,))
        conn.commit()
        flash(
            "Scan session deleted. The original XML file was not deleted.",
            "success",
        )
    except sqlite3.Error:
        conn.rollback()
        logging.exception("Failed to delete scan session %s", session_id)
        flash("The scan session could not be deleted.", "danger")
    finally:
        conn.close()

    return redirect(url_for("core.index"))


# ---------------------
# Route: Upload + Import XML
# ---------------------
@bp.route("/upload", methods=["POST"])
def upload_xml():
    """Handle the HTTP request for one Nmap XML import."""
    uploaded = request.files.get("xmlfile")

    if uploaded is None or not uploaded.filename:
        flash("Please choose an XML file to import.", "warning")
        return redirect(url_for("core.index"))

    try:
        session_id = import_nmap_xml(
            uploaded,
            upload_folder=UPLOAD_FOLDER,
            database_path=DB_PATH,
        )
    except ImportValidationError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("core.index"))
    except DuplicateScanXml as exc:
        flash(str(exc), "info")
        return redirect(url_for("core.index"))
    except ParserExecutionError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("core.index"))
    except UploadHistoryError as exc:
        flash(
            "The scan was imported, but its upload history could not be saved.",
            "warning",
        )
        return redirect(url_for("scans.scan_detail", session_id=exc.session_id))

    flash(f"Imported XML as session #{session_id}", "success")
    return redirect(url_for("scans.scan_detail", session_id=session_id))
