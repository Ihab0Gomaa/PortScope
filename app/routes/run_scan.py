"""Controlled Nmap execution and progress streaming."""

from datetime import datetime
import logging
import os
from pathlib import Path
import shutil
import subprocess
import time
from threading import Thread
import xml.etree.ElementTree as ET

from flask import Blueprint, Response, flash, jsonify, redirect, request, url_for
from werkzeug.utils import secure_filename

from app.utils.parse2_nmap import parse_and_insert
from app.utils.scan_scope import (
    ScanScopeError,
    live_scanning_enabled,
    validate_scan_target,
)
from app.utils.scanner_presets import SCAN_CATEGORIES

bp = Blueprint("run_scan", __name__)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCANS_DIR = PROJECT_ROOT / "scans"


@bp.route("/run_scan", methods=["POST"])
def run_scan():
    """Start a scan only after all local scope and authorization checks pass."""
    if not live_scanning_enabled():
        return jsonify({"error": "Live scanning is disabled. Import an Nmap XML file instead."}), 403

    category = request.form.get("category", "").strip()
    if category not in SCAN_CATEGORIES:
        return jsonify({"error": "Unknown scan category."}), 400

    if request.form.get("authorized") != "yes":
        return jsonify({"error": "Confirm that you are authorized to scan this lab network."}), 403

    try:
        target = validate_scan_target(request.form.get("target", ""))
    except ScanScopeError as exc:
        return jsonify({"error": str(exc)}), 400

    timestamp = (
        datetime.now()
        .isoformat(timespec="microseconds")
        .replace(":", "-")
        .replace(".", "-")
    )
    output_dir = SCANS_DIR
    output_dir.mkdir(parents=True, exist_ok=True)

    safe_category = category.replace(" ", "_")
    xml_filename = f"scan_{safe_category}_{timestamp}.xml"
    tmp_xml_path = output_dir / f"{xml_filename}.tmp"
    final_xml_path = output_dir / xml_filename
    log_filename = f"log_{safe_category}_{timestamp}.txt"
    log_path = output_dir / log_filename
    log_path.touch(exist_ok=False)

    def background_scan():
        try:
            command = (
                ["nmap"]
                + SCAN_CATEGORIES[category]["nmap_args"]
                + ["-oX", str(tmp_xml_path), target]
            )
            logging.info("Starting authorized PortScope scan for %s (%s)", target, category)

            with log_path.open("w", encoding="utf-8") as log_file:
                log_file.write(f"PortScope target: {target}\n")
                log_file.write("Authorization confirmation received from the local operator.\n")
                process = subprocess.Popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                if process.stdout is not None:
                    for line in process.stdout:
                        log_file.write(line)
                        log_file.flush()
                return_code = process.wait()

                if return_code != 0:
                    log_file.write(f"\n[ERROR] Nmap exited with status {return_code}.\n")
                    log_file.write("Nmap done (failed)\n")
                    return

            if not tmp_xml_path.is_file():
                raise RuntimeError("Nmap did not produce an XML output file.")

            try:
                ET.parse(str(tmp_xml_path))
            except ET.ParseError as exc:
                corrupt_path = tmp_xml_path.with_suffix(tmp_xml_path.suffix + ".corrupt")
                shutil.copy2(tmp_xml_path, corrupt_path)
                with log_path.open("a", encoding="utf-8") as log_file:
                    log_file.write(f"[FATAL] XML parse error: {exc}. Copy: {corrupt_path.name}\n")
                    log_file.write("Nmap done (failed)\n")
                return

            os.replace(tmp_xml_path, final_xml_path)
            parse_and_insert(str(final_xml_path), str(log_path))

        except Exception as exc:
            logging.exception("PortScope background scan failed")
            with log_path.open("a", encoding="utf-8") as log_file:
                log_file.write(f"[ERROR] {exc}\n")
                log_file.write("Nmap done (failed)\n")

    Thread(target=background_scan, daemon=True).start()
    return jsonify({"log": log_filename}), 202


@bp.route("/scan_progress/<logfile>")
def scan_progress(logfile):
    """Stream progress for a generated PortScope log file only."""
    if (
        secure_filename(logfile) != logfile
        or not logfile.startswith("log_")
        or not logfile.endswith(".txt")
    ):
        return jsonify({"error": "Invalid scan log name."}), 400

    log_path = SCANS_DIR / logfile
    if not log_path.is_file():
        return jsonify({"error": "Scan log not found."}), 404

    def stream():
        last_pos = 0
        percent = 0
        stages = [
            ("Initiating Ping Scan", 10),
            ("Completed Ping Scan", 20),
            ("Initiating SYN Stealth Scan", 30),
            ("Completed SYN Stealth Scan", 40),
            ("Initiating Service scan", 60),
            ("Completed Service scan", 80),
            ("OS detection", 90),
            ("Nmap done", 100),
        ]

        while percent < 100:
            try:
                if log_path.is_file():
                    with log_path.open("r", encoding="utf-8", errors="replace") as log_file:
                        log_file.seek(last_pos)
                        lines = log_file.read()
                        last_pos = log_file.tell()

                    for marker, stage_percent in stages:
                        if marker in lines and stage_percent > percent:
                            percent = stage_percent
                            yield f"data: {percent}\n\n"

                time.sleep(1)
            except GeneratorExit:
                break

    return Response(stream(), content_type="text/event-stream")
