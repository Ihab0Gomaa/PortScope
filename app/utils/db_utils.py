# app/utils/db_utils.py
# ---------------------
# Utility functions for working with the database
# ---------------------

import sqlite3
import os, sys
from datetime import datetime
from app.config import DB_PATH
from collections import defaultdict

# ------------------------
# Scan repository compatibility interface
# ------------------------

from app.repositories import scan_repository


def _format_import_time(value):
    """Format an ISO upload time for the UI without changing stored timestamps."""
    return scan_repository._format_import_time(value)


def get_scan_summaries(scan_type=None, timestamp=None):
    return scan_repository.get_scan_summaries(
        scan_type=scan_type,
        timestamp=timestamp,
        database_path=DB_PATH,
    )


def get_dashboard_summary(session_ids):
    return scan_repository.get_dashboard_summary(
        session_ids,
        database_path=DB_PATH,
    )


def get_session_metrics(session_ids):
    return scan_repository.get_session_metrics(
        session_ids,
        database_path=DB_PATH,
    )


def get_scan_details(session_id, ip=None, port=None, service=None):
    return scan_repository.get_scan_details(
        session_id,
        ip=ip,
        port=port,
        service=service,
        database_path=DB_PATH,
    )


def get_scan_summary(session_id):
    return scan_repository.get_scan_summary(session_id, database_path=DB_PATH)


def get_session_info(session_id):
    return scan_repository.get_session_info(session_id, database_path=DB_PATH)


def get_scan_capture_time(session_id):
    return scan_repository.get_scan_capture_time(session_id, database_path=DB_PATH)


def get_hosts_and_ports(session_id):
    return scan_repository.get_hosts_and_ports(session_id, database_path=DB_PATH)


# ------------------------
# 🏷️ Tagging Functions
# ------------------------

# ------------------------
# Tag repository compatibility interface
# ------------------------

from app.repositories import tag_repository


def normalize_mac(mac):
    """Normalize common MAC separators and casing for identity comparisons."""
    return tag_repository.normalize_mac(mac)


def get_tags(ip, mac=None, session_id=None):
    """Retrieve global and session tags through the tag repository."""
    return tag_repository.get_tags(
        ip,
        mac=mac,
        session_id=session_id,
        database_path=DB_PATH,
    )


def set_tag(session_id, ip, mac, tag_type, tag_value, cursor=None):
    """Set or clear tags using the configured database or supplied cursor."""
    return tag_repository.set_tag(
        session_id,
        ip,
        mac,
        tag_type,
        tag_value,
        cursor=cursor,
        database_path=DB_PATH,
    )


# ------------------------
# ------------------------
# Comparison repository compatibility interface
# ------------------------

from app.repositories import comparison_repository


def compute_diff(old_id, new_id):
    """Return host and port differences for two imported sessions."""
    return comparison_repository.compute_diff(
        old_id,
        new_id,
        database_path=DB_PATH,
    )


def get_detailed_port_info(old_id, new_id, ip, port, protocol=None):
    """Fetch a matching port from both sessions using the configured database."""
    return comparison_repository.get_detailed_port_info(
        old_id,
        new_id,
        ip,
        port,
        protocol=protocol,
        database_path=DB_PATH,
    )


# ------------------------
# Initialization
# ------------------------

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            scan_type TEXT,
            xml_path TEXT,
            log_path TEXT,
            log_text TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            ip TEXT,
            hostname TEXT,
            mac_addr TEXT,
            vendor TEXT,
            protocol TEXT,
            port INTEGER,
            state TEXT,
            service TEXT,
            product TEXT,
            version TEXT,
            os TEXT,
            cpe TEXT,
            uptime TEXT,
            last_boot TEXT,
            script TEXT, risk_score INTEGER DEFAULT 0,
            FOREIGN KEY(session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id INTEGER,
            ip TEXT,
            tag_type TEXT,
            tag_value TEXT,
            UNIQUE(session_id, ip, tag_type),
            FOREIGN KEY(session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS global_tags (
            ip TEXT,
            mac_addr TEXT,
            device_tag TEXT,
            service_tag TEXT,
            PRIMARY KEY (ip, mac_addr)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS uploads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            upload_time TEXT,
            session_id INTEGER,
            FOREIGN KEY(session_id) REFERENCES scan_sessions(id) ON DELETE SET NULL
        )
    """)

    conn.commit()
    conn.close()
    print("Database initialized with all necessary tables.")

