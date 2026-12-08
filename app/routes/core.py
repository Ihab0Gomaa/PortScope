from flask import Blueprint, render_template, request, redirect, flash, url_for
from werkzeug.utils import secure_filename
from app.utils.db_utils import get_scan_summaries, get_dashboard_summary
from app.config import DB_PATH, UPLOAD_FOLDER
import sys
import os
import sqlite3
import subprocess
from datetime import datetime
import logging
import xml.etree.ElementTree as ET
import hashlib
from uuid import uuid4
from app.utils import custom_logging

bp = Blueprint("core", __name__)

@bp.route("/")
def index():
    """Show the imported scan history."""
    scan_type = request.args.get("scan_type")
    timestamp = request.args.get("timestamp")
    scans = get_scan_summaries(scan_type=scan_type, timestamp=timestamp)
    summary = get_dashboard_summary(scan[0] for scan in scans)
    return render_template("index.html", scans=scans, summary=summary)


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
# XML import validation
# ---------------------

MAX_XML_UPLOAD_BYTES = 10 * 1024 * 1024


def validate_nmap_xml(file_stream):
    """Validate an uploaded Nmap XML document before saving or parsing it."""
    payload = file_stream.read(MAX_XML_UPLOAD_BYTES + 1)
    file_stream.seek(0)

    if not payload:
        raise ValueError("The selected XML file is empty.")
    if len(payload) > MAX_XML_UPLOAD_BYTES:
        raise ValueError("The XML file is too large. Maximum size is 10 MB.")
    if b"<!ENTITY" in payload.upper():
        raise ValueError("XML entity declarations are not supported.")

    try:
        root = ET.fromstring(payload)
    except ET.ParseError as exc:
        raise ValueError(f"The XML file is not well-formed: {exc}") from exc

    if root.tag != "nmaprun":
        raise ValueError("This file is XML, but it is not an Nmap scan results file.")

    return hashlib.sha256(payload).hexdigest()


def _is_duplicate_scan_xml(content_hash):
    """Check stored source XML files for identical content without changing the DB schema."""
    try:
        conn = sqlite3.connect(DB_PATH, timeout=5.0)
        try:
            stored_paths = conn.execute(
                "SELECT xml_path FROM scan_sessions WHERE xml_path IS NOT NULL"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        logging.warning("Could not check previous XML imports for duplicates", exc_info=True)
        return False

    for (stored_path,) in stored_paths:
        if not stored_path or not os.path.isfile(stored_path):
            continue
        digest = hashlib.sha256()
        try:
            with open(stored_path, "rb") as existing_file:
                for chunk in iter(lambda: existing_file.read(64 * 1024), b""):
                    digest.update(chunk)
        except OSError:
            logging.warning("Could not read previous XML file for duplicate check: %s", stored_path)
            continue
        if digest.hexdigest() == content_hash:
            return True
    return False


def _remove_import_artifacts(*paths):
    """Remove files left behind by an unsuccessful import."""
    for path in paths:
        if not path:
            continue
        try:
            if os.path.isfile(path):
                os.remove(path)
        except OSError:
            logging.warning("Could not remove failed import file: %s", path, exc_info=True)


# ---------------------
# Route: Upload + Import XML
# ---------------------
@bp.route("/upload", methods=["POST"])
def upload_xml():
    """Validate and import one Nmap XML file into the scan history."""
    uploaded = request.files.get("xmlfile")

    if uploaded is None or not uploaded.filename:
        flash("Please choose an XML file to import.", "warning")
        return redirect(url_for("core.index"))

    if not uploaded.filename.lower().endswith(".xml"):
        flash("Please choose a file with the .xml extension.", "warning")
        return redirect(url_for("core.index"))

    safe_name = secure_filename(uploaded.filename)
    if not safe_name:
        flash("The selected filename is not valid.", "warning")
        return redirect(url_for("core.index"))

    try:
        content_hash = validate_nmap_xml(uploaded.stream)
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("core.index"))

    if _is_duplicate_scan_xml(content_hash):
        flash("This XML file has already been imported.", "info")
        return redirect(url_for("core.index"))

    timestamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    stem = os.path.splitext(safe_name)[0] or "nmap_scan"
    saved_name = f"{stem}_{timestamp}_{uuid4().hex[:10]}.xml"

    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    save_path = os.path.join(UPLOAD_FOLDER, saved_name)
    log_path = os.path.join(UPLOAD_FOLDER, f"log_{os.path.splitext(saved_name)[0]}.txt")
    parse_script = os.path.join(base_dir, "app", "utils", "parse2_nmap.py")

    try:
        uploaded.save(save_path)
        result = subprocess.run(
            [sys.executable, parse_script, save_path, log_path],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ, "PYTHONPATH": base_dir},
        )
        session_ids = [
            line.strip()
            for line in result.stdout.splitlines()
            if line.strip().isdigit()
        ]
        if not session_ids:
            logging.error(
                "Parser did not return a session ID. stdout=%r stderr=%r",
                result.stdout,
                result.stderr,
            )
            _remove_import_artifacts(save_path, log_path)
            flash("The XML could not be imported. No scan session was created.", "danger")
            return redirect(url_for("core.index"))
        session_id = int(session_ids[-1])

    except subprocess.CalledProcessError as exc:
        logging.error("Nmap XML parser failed: %s", exc.stderr or exc)
        _remove_import_artifacts(save_path, log_path)
        flash("Import failed. Check that the file contains valid Nmap scan data.", "danger")
        return redirect(url_for("core.index"))
    except (OSError, RuntimeError):
        logging.exception("Could not complete Nmap XML import")
        _remove_import_artifacts(save_path, log_path)
        flash("The XML import could not be completed. Check the application logs.", "danger")
        return redirect(url_for("core.index"))

    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute(
                "INSERT INTO uploads (filename, upload_time, session_id) VALUES (?, ?, ?)",
                (saved_name, datetime.now().isoformat(), session_id),
            )
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error:
        logging.exception("Imported session %s but could not record its upload history", session_id)
        flash("The scan was imported, but its upload history could not be saved.", "warning")
        return redirect(url_for("scans.scan_detail", session_id=session_id))

    flash(f"Imported XML as session #{session_id}", "success")
    return redirect(url_for("scans.scan_detail", session_id=session_id))
