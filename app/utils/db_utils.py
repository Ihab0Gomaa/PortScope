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
# Diff Comparison Utilities
# ------------------------

# Main function to compute the differences between two scan sessions
def compute_diff(old_id, new_id):
    """Return host and port differences, matching each port by protocol and number."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    def clean(value):
        return (value or "").strip()

    def clean_lower(value):
        return clean(value).lower()

    compared_fields = (
        "state", "service", "version", "product", "os",
        "cpe", "uptime", "last_boot", "script",
    )

    def load_ports(session_id, ip):
        cur.execute(
            """
            SELECT protocol, port, state, service, version, product, os,
                   cpe, uptime, last_boot, script
            FROM scan_results
            WHERE session_id = ? AND ip = ? AND port IS NOT NULL
            """,
            (session_id, ip),
        )
        records = {}
        for row in cur.fetchall():
            protocol = clean(row[0])
            port = int(row[1])
            key = (protocol.lower(), port)
            records[key] = {
                "protocol": protocol,
                "state": clean(row[2]),
                "service": clean(row[3]),
                "version": clean(row[4]),
                "product": clean(row[5]),
                "os": clean(row[6]),
                "cpe": clean(row[7]),
                "uptime": clean(row[8]),
                "last_boot": clean(row[9]),
                "script": clean(row[10]),
            }
        return records

    def snapshot(record):
        return {
            field: record.get(field, "") or "—"
            for field in compared_fields
        }

    cur.execute(
        "SELECT DISTINCT ip FROM scan_results WHERE session_id = ?",
        (new_id,),
    )
    new_hosts = {row[0] for row in cur.fetchall() if row[0]}

    cur.execute(
        "SELECT DISTINCT ip FROM scan_results WHERE session_id = ?",
        (old_id,),
    )
    old_hosts = {row[0] for row in cur.fetchall() if row[0]}

    added_hosts = new_hosts - old_hosts
    removed_hosts = old_hosts - new_hosts
    port_changes = {}

    for ip in new_hosts.union(old_hosts):
        new_data = load_ports(new_id, ip)
        old_data = load_ports(old_id, ip)

        side_by_side = []
        port_keys = sorted(
            set(new_data) | set(old_data),
            key=lambda item: (item[0], item[1]),
        )

        for protocol_key, port in port_keys:
            old = old_data.get((protocol_key, port), {})
            new = new_data.get((protocol_key, port), {})

            if not old:
                change_type = "added"
            elif not new:
                change_type = "removed"
            else:
                change_type = "changed"

            changes = {
                "protocol": new.get("protocol") or old.get("protocol") or protocol_key,
                "port": port,
                "change_type": change_type,
            }

            if change_type in ("added", "removed"):
                # An absent side is still a real port-level change. Populate all
                # comparison cells so the UI can show explicit missing values.
                changes.update({
                    "old_state": old.get("state", "") or "—",
                    "new_state": new.get("state", "") or "—",
                    "old_svc_ver": (
                        f"{old.get('service', '')} {old.get('version', '')}".strip() or "—"
                    ),
                    "new_svc_ver": (
                        f"{new.get('service', '')} {new.get('version', '')}".strip() or "—"
                    ),
                    "old_product": old.get("product", "") or "—",
                    "new_product": new.get("product", "") or "—",
                    "old_os": old.get("os", "") or "—",
                    "new_os": new.get("os", "") or "—",
                    "old_cpe": old.get("cpe", "") or "—",
                    "new_cpe": new.get("cpe", "") or "—",
                    "old_uptime": old.get("uptime", "") or "—",
                    "new_uptime": new.get("uptime", "") or "—",
                    "old_last_boot": old.get("last_boot", "") or "—",
                    "new_last_boot": new.get("last_boot", "") or "—",
                    "old_script": old.get("script", "") or "—",
                    "new_script": new.get("script", "") or "—",
                })
            else:
                if clean_lower(old.get("state")) != clean_lower(new.get("state")):
                    changes["old_state"] = old.get("state") or "—"
                    changes["new_state"] = new.get("state") or "—"

                if (
                    clean_lower(old.get("service")) != clean_lower(new.get("service"))
                    or clean_lower(old.get("version")) != clean_lower(new.get("version"))
                ):
                    changes["old_svc_ver"] = (
                        f"{old.get('service', '')} {old.get('version', '')}".strip() or "—"
                    )
                    changes["new_svc_ver"] = (
                        f"{new.get('service', '')} {new.get('version', '')}".strip() or "—"
                    )

                for field, old_key, new_key in (
                    ("product", "old_product", "new_product"),
                    ("os", "old_os", "new_os"),
                    ("cpe", "old_cpe", "new_cpe"),
                    ("script", "old_script", "new_script"),
                ):
                    if clean_lower(old.get(field)) != clean_lower(new.get(field)):
                        changes[old_key] = old.get(field) or "—"
                        changes[new_key] = new.get(field) or "—"

                for field, old_key, new_key in (
                    ("uptime", "old_uptime", "new_uptime"),
                    ("last_boot", "old_last_boot", "new_last_boot"),
                ):
                    if clean(old.get(field)) != clean(new.get(field)):
                        changes[old_key] = old.get(field) or "—"
                        changes[new_key] = new.get(field) or "—"

            # For ordinary ports, include only real field changes. Added and
            # removed ports are always retained even if optional metadata is empty.
            if change_type != "changed" or len(changes) > 3:
                changes["full_old"] = snapshot(old)
                changes["full_new"] = snapshot(new)
                side_by_side.append(changes)

        if side_by_side:
            cur.execute(
                """
                SELECT hostname, mac_addr FROM scan_results
                WHERE session_id = ? AND ip = ?
                ORDER BY id DESC LIMIT 1
                """,
                (new_id, ip),
            )
            result = cur.fetchone()
            if not result:
                cur.execute(
                    """
                    SELECT hostname, mac_addr FROM scan_results
                    WHERE session_id = ? AND ip = ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (old_id, ip),
                )
                result = cur.fetchone()
            hostname, mac = result if result else ("", "")

            tags = []
            cur.execute(
                """
                SELECT device_tag, service_tag
                FROM global_tags
                WHERE ip = ?
                  AND UPPER(REPLACE(REPLACE(REPLACE(
                        TRIM(COALESCE(mac_addr, '')), ':', ''
                      ), '-', ''), ' ', '')) = ?
                LIMIT 1
                """,
                (ip, normalize_mac(mac)),
            )
            tag_row = cur.fetchone()
            if tag_row:
                device_tag, service_tag = tag_row
                if device_tag:
                    tags.append(f"Device: {device_tag}")
                if service_tag:
                    tags.append(f"Service: {service_tag}")

            port_changes[ip] = {
                "side_by_side": side_by_side,
                "hostname": hostname,
                "mac": mac,
                "tags": tags,
            }

    conn.close()

    return {
        "added_hosts": sorted(added_hosts),
        "removed_hosts": sorted(removed_hosts),
        "port_changes": port_changes,
    }


# ------------------------
# Retrieve detailed info for a specific IP/Port combo from both sessions
# ------------------------
def get_detailed_port_info(old_id, new_id, ip, port, protocol=None):
    """Fetch the matching port from both scans, optionally scoped by protocol."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    def get_info(session_id):
        query = """
            SELECT * FROM scan_results
            WHERE session_id = ? AND ip = ? AND port = ?
        """
        params = [session_id, ip, port]
        if protocol:
            query += " AND LOWER(protocol) = LOWER(?)"
            params.append(protocol)
        cursor.execute(query, params)
        return cursor.fetchone()

    try:
        old_info = get_info(old_id)
        new_info = get_info(new_id)
        return old_info, new_info
    finally:
        conn.close()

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

