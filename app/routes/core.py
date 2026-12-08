from flask import Blueprint, render_template, request, redirect, flash, url_for
from werkzeug.utils import secure_filename
from app.utils.db_utils import get_scan_summaries
from app.config import DB_PATH, UPLOAD_FOLDER
import sys
import os
import sqlite3
import subprocess
from datetime import datetime
import re
import logging
from app.utils import custom_logging

bp = Blueprint("core", __name__)

@bp.route("/")
def index():
    """Show the imported scan history."""
    scan_type = request.args.get("scan_type")
    timestamp = request.args.get("timestamp")
    scans = get_scan_summaries(scan_type=scan_type, timestamp=timestamp)
    return render_template("index.html", scans=scans)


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
            "Scan session deleted. The original XML file remains in the imports folder.",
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

