"""Database operations for reusable device and service tags."""

from __future__ import annotations

import sqlite3
from contextlib import closing

from app.config import DB_PATH as DEFAULT_DATABASE_PATH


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


def get_tags(ip, mac=None, session_id=None, *, database_path=None):
    """
    Retrieve global device tags and tags belonging to one scan session.

    Global tags are matched by the exact (IP, normalized MAC) identity.
    If a MAC is unavailable, only an IP-only global record (empty MAC) matches.
    Session tags are always scoped by session_id and IP.
    """
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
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


def set_tag(session_id, ip, mac, tag_type, tag_value, cursor=None, *, database_path=None):
    """
    Set or clear one tag in both the scan-local and global tag stores.

    The scan-local value is keyed by (session_id, IP). The global value is
    keyed by (IP, normalized MAC), while preserving the stored MAC formatting
    of an existing matching record.
    """
    if tag_type not in ("device", "service"):
        raise ValueError("tag_type must be 'device' or 'service'")

    database_path = database_path or DEFAULT_DATABASE_PATH
    owns_connection = cursor is None
    conn = sqlite3.connect(database_path) if owns_connection else None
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


