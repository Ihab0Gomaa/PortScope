"""Service layer for validating and importing Nmap XML files.

The Flask route translates service outcomes into user-facing messages. This
module owns the import workflow and keeps the parser in a separate process.
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from contextlib import closing
from datetime import datetime
from uuid import uuid4
import xml.etree.ElementTree as ET

from werkzeug.utils import secure_filename

from app.config import DB_PATH as DEFAULT_DATABASE_PATH
from app.config import PROJECT_ROOT, UPLOAD_FOLDER as DEFAULT_UPLOAD_FOLDER

logger = logging.getLogger(__name__)

MAX_XML_UPLOAD_BYTES = 10 * 1024 * 1024
# Allow multipart headers/boundaries while keeping the overall request bounded.
MAX_UPLOAD_REQUEST_BYTES = MAX_XML_UPLOAD_BYTES + 64 * 1024


class ImportValidationError(ValueError):
    """The selected file is not a supported Nmap XML document."""


class DuplicateScanXml(RuntimeError):
    """The exact XML content has already been imported."""


class ParserExecutionError(RuntimeError):
    """The parser did not produce a scan session."""


class UploadHistoryError(RuntimeError):
    """The scan was imported, but upload-history persistence failed."""

    def __init__(self, session_id):
        super().__init__("The imported scan's upload history could not be saved.")
        self.session_id = session_id


def validate_nmap_xml(file_stream):
    """Validate one Nmap XML file and return its SHA-256 digest."""
    payload = file_stream.read(MAX_XML_UPLOAD_BYTES + 1)
    file_stream.seek(0)

    if not payload:
        raise ImportValidationError("The selected XML file is empty.")
    if len(payload) > MAX_XML_UPLOAD_BYTES:
        raise ImportValidationError("The XML file is too large. Maximum size is 10 MB.")
    if b"<!ENTITY" in payload.upper():
        raise ImportValidationError("XML entity declarations are not supported.")

    try:
        root = ET.fromstring(payload)
    except ET.ParseError as exc:
        raise ImportValidationError(f"The XML file is not well-formed: {exc}") from exc

    if root.tag != "nmaprun":
        raise ImportValidationError("This file is XML, but it is not an Nmap scan results file.")

    return hashlib.sha256(payload).hexdigest()


def _is_duplicate_scan_xml(content_hash, database_path):
    """Check stored source XML files for identical content."""
    try:
        with closing(sqlite3.connect(database_path, timeout=5.0)) as conn:
            stored_paths = conn.execute(
                "SELECT xml_path FROM scan_sessions WHERE xml_path IS NOT NULL"
            ).fetchall()
    except sqlite3.Error:
        logger.warning("Could not check previous XML imports for duplicates", exc_info=True)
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
            logger.warning("Could not read previous XML file for duplicate check: %s", stored_path)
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
            logger.warning("Could not remove failed import file: %s", path, exc_info=True)


def _run_parser(save_path, log_path, database_path, upload_folder):
    """Run the isolated parser process with the same configured data paths."""
    project_root = Path(PROJECT_ROOT)
    parser_script = project_root / "app" / "utils" / "parse2_nmap.py"
    environment = {
        **os.environ,
        "PYTHONPATH": str(project_root),
        "PORTSCOPE_DATABASE_PATH": database_path,
        "PORTSCOPE_UPLOAD_FOLDER": upload_folder,
    }
    return subprocess.run(
        [sys.executable, str(parser_script), save_path, log_path],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )


def _session_id_from_output(stdout):
    """Read the parser's final numeric session identifier."""
    session_ids = [
        line.strip()
        for line in (stdout or "").splitlines()
        if line.strip().isdigit()
    ]
    return int(session_ids[-1]) if session_ids else None


def import_nmap_xml(uploaded, *, upload_folder=None, database_path=None):
    """Validate, store, parse, and register one uploaded Nmap XML file."""
    upload_folder = os.path.abspath(upload_folder or DEFAULT_UPLOAD_FOLDER)
    database_path = os.path.abspath(database_path or DEFAULT_DATABASE_PATH)

    original_name = getattr(uploaded, "filename", "") or ""
    if not original_name.lower().endswith(".xml"):
        raise ImportValidationError("Please choose a file with the .xml extension.")

    safe_name = secure_filename(original_name)
    if not safe_name:
        raise ImportValidationError("The selected filename is not valid.")

    content_hash = validate_nmap_xml(uploaded.stream)
    if _is_duplicate_scan_xml(content_hash, database_path):
        raise DuplicateScanXml("This XML file has already been imported.")

    timestamp = datetime.now().strftime("%Y%m%dT%H%M%S")
    stem = os.path.splitext(safe_name)[0] or "nmap_scan"
    saved_name = f"{stem}_{timestamp}_{uuid4().hex[:10]}.xml"
    save_path = os.path.join(upload_folder, saved_name)
    log_path = os.path.join(
        upload_folder,
        f"log_{os.path.splitext(saved_name)[0]}.txt",
    )

    try:
        os.makedirs(upload_folder, exist_ok=True)
        uploaded.save(save_path)
        result = _run_parser(save_path, log_path, database_path, upload_folder)
    except subprocess.CalledProcessError as exc:
        logger.error("Nmap XML parser failed: %s", exc.stderr or exc)
        _remove_import_artifacts(save_path, log_path)
        raise ParserExecutionError(
            "Import failed. Check that the file contains valid Nmap scan data."
        ) from exc
    except (OSError, RuntimeError) as exc:
        logger.exception("Could not complete Nmap XML import")
        _remove_import_artifacts(save_path, log_path)
        raise ParserExecutionError(
            "The XML import could not be completed. Check the application logs."
        ) from exc

    session_id = _session_id_from_output(result.stdout)
    if session_id is None:
        logger.error(
            "Parser did not return a session ID. stdout=%r stderr=%r",
            result.stdout,
            result.stderr,
        )
        _remove_import_artifacts(save_path, log_path)
        raise ParserExecutionError(
            "The XML could not be imported. No scan session was created."
        )

    try:
        conn = sqlite3.connect(database_path)
        try:
            conn.execute(
                "INSERT INTO uploads (filename, upload_time, session_id) VALUES (?, ?, ?)",
                (saved_name, datetime.now().isoformat(), session_id),
            )
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        logger.exception("Imported session %s but could not record its upload history", session_id)
        raise UploadHistoryError(session_id) from exc

    return session_id
