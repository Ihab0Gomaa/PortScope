"""Read-only queries and summaries for imported scan sessions."""

from __future__ import annotations

import sqlite3
from datetime import datetime

from app.config import DB_PATH as DEFAULT_DATABASE_PATH


_NORMALIZED_MAC_SQL = """UPPER(REPLACE(REPLACE(REPLACE(
    TRIM(COALESCE(mac_addr, '')), ':', ''
), '-', ''), ' ', ''))"""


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


def get_scan_summaries(scan_type=None, timestamp=None, *, database_path=None):
    """Return session summaries using upload time when it is available."""
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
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
def get_dashboard_summary(session_ids, *, database_path=None):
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
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT COUNT(*)
            FROM (
                SELECT session_id, ip, {_NORMALIZED_MAC_SQL} AS mac_identity
                FROM scan_results
                WHERE session_id IN ({placeholders})
                  AND ip IS NOT NULL AND TRIM(ip) <> ''
                GROUP BY session_id, ip, mac_identity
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

def get_session_metrics(session_ids, *, database_path=None):
    """Return host and open-port counts for each selected scan session."""
    selected_ids = sorted({int(session_id) for session_id in session_ids})
    metrics = {
        session_id: {"hosts": 0, "open_ports": 0}
        for session_id in selected_ids
    }
    if not selected_ids:
        return metrics

    placeholders = ",".join("?" for _ in selected_ids)
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
    try:
        cursor = conn.cursor()
        cursor.execute(
            f"""
            SELECT session_id, COUNT(*)
            FROM (
                SELECT session_id, ip, {_NORMALIZED_MAC_SQL} AS mac_identity
                FROM scan_results
                WHERE session_id IN ({placeholders})
                  AND ip IS NOT NULL AND TRIM(ip) <> ''
                GROUP BY session_id, ip, mac_identity
            )
            GROUP BY session_id
            """,
            selected_ids,
        )
        host_counts = dict(cursor.fetchall())

        cursor.execute(
            f"""
            SELECT session_id, SUM(CASE
                WHEN port IS NOT NULL
                 AND LOWER(TRIM(COALESCE(state, ''))) = 'open'
                THEN 1 ELSE 0
            END)
            FROM scan_results
            WHERE session_id IN ({placeholders})
            GROUP BY session_id
            """,
            selected_ids,
        )
        open_port_counts = dict(cursor.fetchall())

        for session_id in selected_ids:
            metrics[session_id] = {
                "hosts": host_counts.get(session_id, 0),
                "open_ports": open_port_counts.get(session_id, 0) or 0,
            }
    finally:
        conn.close()

    return metrics


def get_scan_details(session_id, ip=None, port=None, service=None, *, database_path=None):
    """
    📄 Get detailed scan results for a session.
    Supports optional filtering by IP, port, or service name.
    Returns: List of result rows for the session.
    """
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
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

def get_scan_summary(session_id, *, database_path=None):
    """
       Summarize scan results:
    - Total hosts scanned
    - Total ports seen
    - Open ports count
    - Unique service types
    - Top 10 ports and services by frequency
    Returns: Dictionary of summary statistics
    """
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
    cursor = conn.cursor()

    cursor.execute(
        f"""
        SELECT COUNT(*)
        FROM (
            SELECT ip, {_NORMALIZED_MAC_SQL} AS mac_identity
            FROM scan_results
            WHERE session_id = ?
              AND ip IS NOT NULL AND TRIM(ip) <> ''
            GROUP BY ip, mac_identity
        )
        """,
        (session_id,),
    )
    total_hosts = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(port) FROM scan_results WHERE session_id = ?", (session_id,))
    total_ports = cursor.fetchone()[0]

    cursor.execute(
        """
        SELECT COUNT(*) FROM scan_results
        WHERE session_id = ?
          AND LOWER(TRIM(COALESCE(state, ''))) = 'open'
        """,
        (session_id,),
    )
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
        WHERE session_id = ?
          AND port IS NOT NULL
          AND LOWER(TRIM(COALESCE(state, ''))) = 'open'
        GROUP BY port ORDER BY COUNT(*) DESC LIMIT 10
    """, (session_id,))
    top_ports = cursor.fetchall()

    cursor.execute("""
        SELECT LOWER(TRIM(service)), COUNT(*) FROM scan_results
        WHERE session_id = ?
          AND LOWER(TRIM(COALESCE(state, ''))) = 'open'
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

def get_session_info(session_id, *, database_path=None):
    """Return a session's import time and scan type for display."""
    database_path = database_path or DEFAULT_DATABASE_PATH
    try:
        conn = sqlite3.connect(database_path)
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
def get_scan_capture_time(session_id, *, database_path=None):
    """Return the original scan time stored from Nmap XML metadata."""
    database_path = database_path or DEFAULT_DATABASE_PATH
    try:
        conn = sqlite3.connect(database_path)
        try:
            row = conn.execute(
                "SELECT timestamp FROM scan_sessions WHERE id = ?",
                (session_id,),
            ).fetchone()
        finally:
            conn.close()
        return _format_import_time(row[0]) if row else "N/A"
    except sqlite3.Error as exc:
        print(f"Error in get_scan_capture_time: {exc}")
        return "Error"


def get_hosts_and_ports(session_id, *, database_path=None):
    """
       Get hosts and ports for a scan session.
    Returns:
        - A set of distinct IPs (hosts) in the session
        - A dictionary mapping each IP to a set of its scanned ports
    """
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
    cur = conn.cursor()

    cur.execute("SELECT DISTINCT ip FROM scan_results WHERE session_id = ?", (session_id,))
    hosts = {row[0] for row in cur.fetchall()}

    cur.execute("SELECT ip, port FROM scan_results WHERE session_id = ?", (session_id,))
    port_map = {}
    for ip, port in cur.fetchall():
        port_map.setdefault(ip, set()).add(port)

    conn.close()
    return hosts, port_map


