# app/routes/core.py
# ---------------------
# Core routes: homepage, delete/undo, upload, cleanup
# ---------------------

from flask import Blueprint, render_template, request, redirect, flash, session, url_for
from werkzeug.utils import secure_filename
from app.utils.db_utils import get_scan_summaries, delete_orphaned_results
from app.config import DB_PATH, UPLOAD_FOLDER
from app.utils.scanner_presets import SCAN_CATEGORIES
from app.utils.scan_scope import live_scanning_enabled
import sys
import os, sqlite3, subprocess, json, secrets
from datetime import datetime
import re
import logging
from app.utils import custom_logging

#  Define core blueprint
bp = Blueprint("core", __name__)

# ---------------------
#  Route: Dashboard Home
# ---------------------
def _has_undo_backup(token):
    """Return whether this browser session has a restorable snapshot."""
    if not token:
        return False
    conn = sqlite3.connect(DB_PATH)
    try:
        return conn.execute(
            "SELECT 1 FROM scan_deletion_backups WHERE token = ?",
            (token,),
        ).fetchone() is not None
    finally:
        conn.close()


def _load_undo_backup(cursor, token):
    """Decode a server-side deletion snapshot using a session-held token."""
    cursor.execute(
        """
        SELECT session_data, results_data, tags_data, uploads_data
        FROM scan_deletion_backups
        WHERE token = ?
        """,
        (token,),
    )
    row = cursor.fetchone()
    if not row:
        return None

    return {
        "session": json.loads(row[0]),
        "results": json.loads(row[1]),
        "tags": json.loads(row[2]),
        "uploads": json.loads(row[3]),
    }


def _restore_scan_result(cursor, row, new_session_id):
    """Restore one scan_results row, preserving its ID when it is available."""
    values = (row[0], new_session_id, *row[2:])
    columns = """
        id, session_id, ip, hostname, mac_addr, vendor, protocol, port,
        state, service, product, version, os, cpe, uptime, last_boot,
        script, risk_score
    """
    placeholders = ", ".join("?" for _ in range(18))
    try:
        cursor.execute(
            f"INSERT INTO scan_results ({columns}) VALUES ({placeholders})",
            values,
        )
    except sqlite3.IntegrityError:
        # Another row may have reused the old primary key while this scan was
        # deleted. Keep the data and let SQLite allocate a fresh row ID.
        cursor.execute(
            """
            INSERT INTO scan_results (
                session_id, ip, hostname, mac_addr, vendor, protocol, port,
                state, service, product, version, os, cpe, uptime, last_boot,
                script, risk_score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (new_session_id, *row[2:]),
        )


def _restore_scan_tag(cursor, row, new_session_id):
    """Restore one session-local tag and preserve its ID when possible."""
    try:
        cursor.execute(
            """
            INSERT INTO tags (id, session_id, ip, tag_type, tag_value)
            VALUES (?, ?, ?, ?, ?)
            """,
            (row[0], new_session_id, row[2], row[3], row[4]),
        )
    except sqlite3.IntegrityError:
        cursor.execute(
            """
            INSERT INTO tags (session_id, ip, tag_type, tag_value)
            VALUES (?, ?, ?, ?)
            """,
            (new_session_id, row[2], row[3], row[4]),
        )


def _restore_upload(cursor, row, new_session_id):
    """Reconnect a detached upload, or recreate it if its row was removed."""
    upload_id, filename, upload_time, _old_session_id = row
    existing = cursor.execute(
        "SELECT filename, upload_time, session_id FROM uploads WHERE id = ?",
        (upload_id,),
    ).fetchone()

    if existing:
        if (
            existing[0] == filename
            and existing[1] == upload_time
            and existing[2] is None
        ):
            cursor.execute(
                "UPDATE uploads SET session_id = ? WHERE id = ?",
                (new_session_id, upload_id),
            )
        elif (
            existing[0] == filename
            and existing[1] == upload_time
            and existing[2] == new_session_id
        ):
            return
        else:
            # Do not hijack an upload row that now belongs to something else.
            cursor.execute(
                """
                INSERT INTO uploads (filename, upload_time, session_id)
                VALUES (?, ?, ?)
                """,
                (filename, upload_time, new_session_id),
            )
        return

    try:
        cursor.execute(
            """
            INSERT INTO uploads (id, filename, upload_time, session_id)
            VALUES (?, ?, ?, ?)
            """,
            (upload_id, filename, upload_time, new_session_id),
        )
    except sqlite3.IntegrityError:
        cursor.execute(
            """
            INSERT INTO uploads (filename, upload_time, session_id)
            VALUES (?, ?, ?)
            """,
            (filename, upload_time, new_session_id),
        )


@bp.route("/")
def index():
    """
    Dashboard index page, optionally filtered by scan_type or timestamp.
    """
    scan_type = request.args.get("scan_type")
    timestamp = request.args.get("timestamp")
    scans = get_scan_summaries(scan_type=scan_type, timestamp=timestamp)
    undo_available = _has_undo_backup(session.get("last_deleted_token"))

    return render_template(
        "index.html",
        scans=scans,
        scan_categories=SCAN_CATEGORIES,
        live_scanning_enabled=live_scanning_enabled(),
        undo_available=undo_available,
    )


# ---------------------
#  Route: Delete a Scan
# ---------------------
@bp.route("/delete/<int:session_id>", methods=["POST"])
def delete_scan(session_id):
    """
    Delete a scan and retain a complete server-side snapshot for one-step undo.

    Related result and scan-local tag rows are explicitly removed because
    SQLite foreign-key enforcement is connection-specific and is not assumed.
    Upload records are detached, not deleted. XML and log files are retained.
    """
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    token = secrets.token_urlsafe(32)

    try:
        cursor = conn.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        cursor.execute(
            """
            SELECT id, timestamp, scan_type, xml_path, log_path, log_text
            FROM scan_sessions
            WHERE id = ?
            """,
            (session_id,),
        )
        session_data = cursor.fetchone()
        if not session_data:
            conn.rollback()
            flash("The selected scan session no longer exists.", "warning")
            return redirect(url_for("core.index"))

        cursor.execute(
            "SELECT * FROM scan_results WHERE session_id = ? ORDER BY id",
            (session_id,),
        )
        results_data = cursor.fetchall()

        cursor.execute(
            """
            SELECT id, session_id, ip, tag_type, tag_value
            FROM tags
            WHERE session_id = ?
            ORDER BY id
            """,
            (session_id,),
        )
        tags_data = cursor.fetchall()

        cursor.execute(
            """
            SELECT id, filename, upload_time, session_id
            FROM uploads
            WHERE session_id = ?
            ORDER BY id
            """,
            (session_id,),
        )
        uploads_data = cursor.fetchall()

        previous_token = session.get("last_deleted_token")
        if previous_token:
            cursor.execute(
                "DELETE FROM scan_deletion_backups WHERE token = ?",
                (previous_token,),
            )

        cursor.execute(
            """
            INSERT INTO scan_deletion_backups (
                token, original_session_id, session_data, results_data,
                tags_data, uploads_data, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                token,
                session_id,
                json.dumps(session_data, ensure_ascii=False),
                json.dumps(results_data, ensure_ascii=False),
                json.dumps(tags_data, ensure_ascii=False),
                json.dumps(uploads_data, ensure_ascii=False),
                datetime.now().isoformat(timespec="seconds"),
            ),
        )

        cursor.execute("DELETE FROM scan_results WHERE session_id = ?", (session_id,))
        cursor.execute("DELETE FROM tags WHERE session_id = ?", (session_id,))
        cursor.execute(
            "UPDATE uploads SET session_id = NULL WHERE session_id = ?",
            (session_id,),
        )
        cursor.execute("DELETE FROM scan_sessions WHERE id = ?", (session_id,))
        if cursor.rowcount != 1:
            raise RuntimeError("The scan session could not be deleted.")

        conn.commit()
        session["last_deleted_token"] = token
        flash("Scan deleted. You can undo this action.", "success")
    except Exception:
        conn.rollback()
        logging.exception("Failed to delete scan session %s", session_id)
        flash("The scan could not be deleted. No changes were saved.", "danger")
    finally:
        conn.close()

    return redirect(url_for("core.index"))


# ---------------------
#  Route: Undo Deletion
# ---------------------
@bp.route("/undo_delete", methods=["POST"])
def undo_delete():
    """Restore the most recently deleted scan from its server-side snapshot."""
    token = session.get("last_deleted_token")
    if not token:
        flash("No scan to undo.", "warning")
        return redirect(url_for("core.index"))

    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    try:
        cursor = conn.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        deleted = _load_undo_backup(cursor, token)
        if not deleted:
            conn.rollback()
            session.pop("last_deleted_token", None)
            flash("The restore snapshot is no longer available.", "warning")
            return redirect(url_for("core.index"))

        session_data = deleted["session"]
        original_id = session_data[0]
        try:
            cursor.execute(
                """
                INSERT INTO scan_sessions (
                    id, timestamp, scan_type, xml_path, log_path, log_text
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                tuple(session_data),
            )
            new_session_id = original_id
        except sqlite3.IntegrityError:
            # The old ID may have been reused after deletion. Never overwrite
            # the new session; restore the deleted scan under a fresh ID.
            cursor.execute(
                """
                INSERT INTO scan_sessions (
                    timestamp, scan_type, xml_path, log_path, log_text
                ) VALUES (?, ?, ?, ?, ?)
                """,
                tuple(session_data[1:]),
            )
            new_session_id = cursor.lastrowid

        for result_row in deleted["results"]:
            _restore_scan_result(cursor, result_row, new_session_id)

        for tag_row in deleted["tags"]:
            _restore_scan_tag(cursor, tag_row, new_session_id)

        for upload_row in deleted["uploads"]:
            _restore_upload(cursor, upload_row, new_session_id)

        cursor.execute(
            "DELETE FROM scan_deletion_backups WHERE token = ?",
            (token,),
        )
        conn.commit()

        session.pop("last_deleted_token", None)
        flash("Scan, results, tags, and upload records restored successfully.", "info")
    except Exception:
        conn.rollback()
        logging.exception("Failed to restore deleted scan")
        flash(
            "The scan could not be restored. Its backup is still available; you can retry.",
            "danger",
        )
    finally:
        conn.close()

    return redirect(url_for("core.index"))


# ---------------------
#  Route: Preview Deleted Scan
# ---------------------
@bp.route("/undo_preview")
def undo_preview():
    """Preview the last deleted scan from its server-side snapshot."""
    token = session.get("last_deleted_token")
    if not token:
        flash("No scan to preview.", "warning")
        return redirect(url_for("core.index"))

    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.cursor()
        deleted = _load_undo_backup(cursor, token)
    finally:
        conn.close()

    if not deleted:
        session.pop("last_deleted_token", None)
        flash("The restore snapshot is no longer available.", "warning")
        return redirect(url_for("core.index"))

    return render_template(
        "undo_preview.html",
        session=deleted["session"],
        results=deleted["results"],
        tags=deleted["tags"],
        uploads=deleted["uploads"],
    )


# ---------------------
#  Route: Cleanup Orphaned Results
# ---------------------
@bp.route("/cleanup_orphans", methods=["POST"])
def cleanup_orphans():
    """
    Deletes results that belong to non-existent sessions.
    """
    deleted_count = delete_orphaned_results()
    if deleted_count == -1:
        flash("Database is locked, try again later.", "warning")
    else:
        flash(f"Cleaned up {deleted_count} orphaned entries.", "info")
    return redirect(url_for("core.index"))


# ---------------------
#  Route: Upload + Import XML
# ---------------------
@bp.route("/upload", methods=["POST"])
def upload_xml():
    """
    Uploads and imports an Nmap XML scan.
    """
    uploaded = request.files.get("xmlfile")

    # ❌ Validate file
    if not uploaded or not uploaded.filename.lower().endswith(".xml"):
        flash("Please select a valid XML file.", "warning")
        return redirect(url_for("core.index"))

    #  Generate unique filename and save
    safe_name = secure_filename(uploaded.filename)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    saved_name = f"{os.path.splitext(safe_name)[0]}_{timestamp}.xml"

    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    upload_dir = UPLOAD_FOLDER
    os.makedirs(upload_dir, exist_ok=True)

    save_path = os.path.join(upload_dir, saved_name)
    uploaded.save(save_path)

    #  Build path for corresponding log file
    log_name = f"log_{os.path.splitext(saved_name)[0].replace('scan_', '')}.txt"
    log_path = os.path.join(upload_dir, log_name)

    #  Call parser script via subprocess using current virtualenv
    venv_python = sys.executable
    parse_script = os.path.join(base_dir, "app", "utils", "parse2_nmap.py")

    try:
        result = subprocess.run(
            [venv_python, parse_script, save_path, log_path],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ, "PYTHONPATH": base_dir}
        )

        #  Extract session ID from parser output
        matches = re.findall(r"\b\d+\b", result.stdout)
        if not matches:
            logging.warning(f"⚠️  Parser stdout:\n{result.stdout}")
            logging.warning(f"⚠️  Parser stderr:\n{result.stderr}")
            flash("Import succeeded, but session ID was not returned properly.", "warning")
            return redirect(url_for("core.index"))

        session_id = int(matches[-1])  # use last number found

    except subprocess.CalledProcessError as e:
        logging.error(f"❌ Failed to import scan: {e.stderr}")
        flash("Import failed. Check server logs for details.", "danger")
        return redirect(url_for("core.index"))

    #  Track upload in uploads table
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO uploads (filename, upload_time, session_id) VALUES (?, ?, ?)",
        (saved_name, datetime.now().isoformat(), session_id)
    )
    conn.commit()
    conn.close()

    flash(f"Imported XML as session #{session_id}", "success")
    return redirect(url_for("scans.scan_detail", session_id=session_id))

