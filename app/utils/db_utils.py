# app/utils/db_utils.py
# ---------------------
# Utility functions for working with the database
# ---------------------

import sqlite3
import os, sys
from datetime import datetime
from app.config import DB_PATH
from collections import defaultdict

# ---------------------
# 🔍 SCAN SESSION RETRIEVAL
# ---------------------

def _format_import_time(value):
    """Format an ISO upload time for the UI without changing stored timestamps."""
    if not value:
        return "Unknown date"
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.strftime("%b %d, %Y · %H:%M")
    except ValueError:
        return str(value)


def get_scan_summaries(scan_type=None, timestamp=None):
    """Return session summaries using upload time when it is available."""
    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.cursor()
        imported_at = """
            COALESCE(
                (SELECT MAX(upload_time) FROM uploads WHERE uploads.session_id = scan_sessions.id),
                scan_sessions.timestamp
            )
        """
        query = f"""
            SELECT scan_sessions.id, {imported_at}, scan_sessions.scan_type
            FROM scan_sessions
            WHERE 1=1
        """
        params = []
        if scan_type:
            query += " AND scan_sessions.scan_type LIKE ?"
            params.append(f"%{scan_type}%")
        if timestamp:
            query += f" AND {imported_at} LIKE ?"
            params.append(f"%{timestamp}%")
        query += f" ORDER BY {imported_at} DESC"

        cursor.execute(query, params)
        results = cursor.fetchall()
        return [
            (session_id, _format_import_time(imported_time), scan_type)
            for session_id, imported_time, scan_type in results
        ]
    finally:
        conn.close()
def get_dashboard_summary(session_ids):
    """Return aggregate counts for the sessions currently visible on the dashboard."""
    selected_ids = sorted({int(session_id) for session_id in session_ids})
    summary = {
        "sessions": len(selected_ids),
        "host_records": 0,
        "port_records": 0,
        "open_ports": 0,
    }
    if not selected_ids:
        return summary

    placeholders = ",".join("?" for _ in selected_ids)
    conn = sqlite3.connect(DB_PATH)
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT COUNT(*)
            FROM (
                SELECT session_id, ip
                FROM scan_results
                WHERE session_id IN ({placeholders})
                  AND ip IS NOT NULL AND TRIM(ip) <> ''
                GROUP BY session_id, ip
            )
            """,
            selected_ids,
        )
        summary["host_records"] = cursor.fetchone()[0]

        cursor.execute(
            f"""
            SELECT COUNT(*)
            FROM scan_results
            WHERE session_id IN ({placeholders}) AND port IS NOT NULL
            """,
            selected_ids,
        )
        summary["port_records"] = cursor.fetchone()[0]

        cursor.execute(
            f"""
            SELECT COUNT(*)
            FROM scan_results
            WHERE session_id IN ({placeholders})
              AND LOWER(TRIM(COALESCE(state, ''))) = 'open'
              AND port IS NOT NULL
            """,
            selected_ids,
        )
        summary["open_ports"] = cursor.fetchone()[0]
    finally:
        conn.close()

    return summary


# 📋 SCAN RESULT DETAILS
# ---------------------

def get_scan_details(session_id, ip=None, port=None, service=None):
    """
    📄 Get detailed scan results for a session.
    Supports optional filtering by IP, port, or service name.
    Returns: List of result rows for the session.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    query = """
        SELECT ip, protocol, port, state, service, product, version, os, script,
              hostname, mac_addr, vendor, uptime, last_boot, cpe, risk_score
        FROM scan_results
        WHERE session_id = ?
    """

    params = [session_id]
    if ip:
        query += " AND ip LIKE ?"
        params.append(f"%{ip}%")
    if port:
        query += " AND port = ?"
        params.append(port)
    if service:
        query += " AND service LIKE ?"
        params.append(f"%{service}%")
    query += " ORDER BY ip, port"

    cursor.execute(query, params)
    results = cursor.fetchall()
    conn.close()
    return results

# ---------------------
# 📊 SCAN SUMMARY AGGREGATES
# ---------------------

def get_scan_summary(session_id):
    """
       Summarize scan results:
    - Total hosts scanned
    - Total ports seen
    - Open ports count
    - Unique service types
    - Top 10 ports and services by frequency
    Returns: Dictionary of summary statistics
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(DISTINCT ip) FROM scan_results WHERE session_id = ?", (session_id,))
    total_hosts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(port) FROM scan_results WHERE session_id = ?", (session_id,))
    total_ports = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM scan_results WHERE session_id = ? AND state = 'open'", (session_id,))
    open_ports = cursor.fetchone()[0]

    cursor.execute(
        """
        SELECT COUNT(DISTINCT LOWER(TRIM(service)))
        FROM scan_results
        WHERE session_id = ?
          AND TRIM(COALESCE(service, '')) <> ''
          AND LOWER(TRIM(service)) <> 'all ports filtered or closed'
        """,
        (session_id,),
    )
    unique_services = cursor.fetchone()[0]

    cursor.execute("""
        SELECT port, COUNT(*) FROM scan_results
        WHERE session_id = ? AND port IS NOT NULL
        GROUP BY port ORDER BY COUNT(*) DESC LIMIT 10
    """, (session_id,))
    top_ports = cursor.fetchall()

    cursor.execute("""
        SELECT LOWER(TRIM(service)), COUNT(*) FROM scan_results
        WHERE session_id = ?
          AND TRIM(COALESCE(service, '')) <> ''
          AND LOWER(TRIM(service)) <> 'all ports filtered or closed'
        GROUP BY LOWER(TRIM(service)) ORDER BY COUNT(*) DESC LIMIT 10
    """, (session_id,))
    top_services = cursor.fetchall()

    conn.close()
    return {
        "total_hosts": total_hosts,
        "total_ports": total_ports,
        "open_ports": open_ports,
        "unique_services": unique_services,
        "top_ports": top_ports,
        "top_services": top_services
    }

# ---------------------
# 🕓 SESSION INFO RETRIEVAL
# ---------------------

def get_session_info(session_id):
    """Return a session's import time and scan type for display."""
    try:
        conn = sqlite3.connect(DB_PATH)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    COALESCE(
                        (SELECT MAX(upload_time) FROM uploads WHERE uploads.session_id = scan_sessions.id),
                        scan_sessions.timestamp
                    ),
                    scan_sessions.scan_type
                FROM scan_sessions
                WHERE scan_sessions.id = ?
                """,
                (session_id,),
            )
            result = cursor.fetchone()
        finally:
            conn.close()
        return (_format_import_time(result[0]), result[1]) if result else ("N/A", "N/A")
    except sqlite3.Error as exc:
        print(f"Error in get_session_info: {exc}")
        return ("Error", "Error")
def get_hosts_and_ports(session_id):
    """
       Get hosts and ports for a scan session.
    Returns:
        - A set of distinct IPs (hosts) in the session
        - A dictionary mapping each IP to a set of its scanned ports
    """
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute("SELECT DISTINCT ip FROM scan_results WHERE session_id = ?", (session_id,))
    hosts = {row[0] for row in cur.fetchall()}

    cur.execute("SELECT ip, port FROM scan_results WHERE session_id = ?", (session_id,))
    port_map = {}
    for ip, port in cur.fetchall():
        port_map.setdefault(ip, set()).add(port)

    conn.close()
    return hosts, port_map


# ------------------------
# 🏷️ Tagging Functions
# ------------------------

def normalize_mac(mac):
    """Normalize common MAC separators and casing for identity comparisons."""
    return (
        str(mac or "")
        .strip()
        .upper()
        .replace(":", "")
        .replace("-", "")
        .replace(" ", "")
    )


def get_tags(ip, mac=None, session_id=None):
    """
    Retrieve global device tags and tags belonging to one scan session.

    Global tags are matched by the exact (IP, normalized MAC) identity.
    If a MAC is unavailable, only an IP-only global record (empty MAC) matches.
    Session tags are always scoped by session_id and IP.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    try:
        mac_is_ambiguous = False
        if not mac and session_id is not None:
            cursor.execute(
                """
                SELECT DISTINCT COALESCE(mac_addr, '')
                FROM scan_results
                WHERE session_id = ? AND ip = ?
                """,
                (session_id, ip),
            )
            session_macs = [row[0] or "" for row in cursor.fetchall()]
            # Never guess which device an IP belongs to when a session contains
            # more than one distinct MAC for that address.
            if len(session_macs) == 1:
                mac = session_macs[0]
            elif len(session_macs) > 1:
                mac_is_ambiguous = True

        global_row = None
        if not mac_is_ambiguous:
            normalized_mac = normalize_mac(mac)
            cursor.execute(
                """
                SELECT device_tag, service_tag
                FROM global_tags
                WHERE ip = ?
                  AND UPPER(REPLACE(REPLACE(REPLACE(
                        TRIM(COALESCE(mac_addr, '')), ':', ''
                      ), '-', ''), ' ', '')) = ?
                LIMIT 1
                """,
                (ip, normalized_mac),
            )
            global_row = cursor.fetchone()
        global_device, global_service = (
            global_row if global_row else ("", "")
        )

        session_tags = {}
        if session_id is not None:
            cursor.execute(
                """
                SELECT tag_type, tag_value
                FROM tags
                WHERE session_id = ? AND ip = ?
                """,
                (session_id, ip),
            )
            session_tags = {
                tag_type: tag_value or ""
                for tag_type, tag_value in cursor.fetchall()
            }

        return {
            "global": {
                "device": global_device or "",
                "service": global_service or "",
            },
            "suggested": {
                "device": session_tags.get("device", ""),
                "service": session_tags.get("service", ""),
            },
        }
    finally:
        conn.close()


def set_tag(session_id, ip, mac, tag_type, tag_value, cursor=None):
    """
    Set or clear one tag in both the scan-local and global tag stores.

    The scan-local value is keyed by (session_id, IP). The global value is
    keyed by (IP, normalized MAC), while preserving the stored MAC formatting
    of an existing matching record.
    """
    if tag_type not in ("device", "service"):
        raise ValueError("tag_type must be 'device' or 'service'")

    owns_connection = cursor is None
    conn = sqlite3.connect(DB_PATH) if owns_connection else None
    active_cursor = conn.cursor() if owns_connection else cursor

    mac = (mac or "").strip()
    normalized_mac = normalize_mac(mac)
    tag_value = (tag_value or "").strip()

    try:
        if tag_value:
            active_cursor.execute(
                """
                INSERT INTO tags (session_id, ip, tag_type, tag_value)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(session_id, ip, tag_type)
                DO UPDATE SET tag_value = excluded.tag_value
                """,
                (session_id, ip, tag_type, tag_value),
            )
        else:
            active_cursor.execute(
                """
                DELETE FROM tags
                WHERE session_id = ? AND ip = ? AND tag_type = ?
                """,
                (session_id, ip, tag_type),
            )

        active_cursor.execute(
            """
            SELECT mac_addr, device_tag, service_tag
            FROM global_tags
            WHERE ip = ?
              AND UPPER(REPLACE(REPLACE(REPLACE(
                    TRIM(COALESCE(mac_addr, '')), ':', ''
                  ), '-', ''), ' ', '')) = ?
            LIMIT 1
            """,
            (ip, normalized_mac),
        )
        existing = active_cursor.fetchone()

        if existing:
            stored_mac, current_device, current_service = existing
            if tag_type == "device":
                current_device = tag_value
            else:
                current_service = tag_value

            if not current_device and not current_service:
                active_cursor.execute(
                    "DELETE FROM global_tags WHERE ip = ? AND mac_addr = ?",
                    (ip, stored_mac),
                )
            else:
                active_cursor.execute(
                    """
                    UPDATE global_tags
                    SET device_tag = ?, service_tag = ?
                    WHERE ip = ? AND mac_addr = ?
                    """,
                    (current_device or "", current_service or "", ip, stored_mac),
                )
        elif tag_value:
            device_tag = tag_value if tag_type == "device" else ""
            service_tag = tag_value if tag_type == "service" else ""
            active_cursor.execute(
                """
                INSERT INTO global_tags (ip, mac_addr, device_tag, service_tag)
                VALUES (?, ?, ?, ?)
                """,
                (ip, mac, device_tag, service_tag),
            )

        if owns_connection:
            conn.commit()
    except Exception:
        if owns_connection:
            conn.rollback()
        raise
    finally:
        if owns_connection:
            conn.close()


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

