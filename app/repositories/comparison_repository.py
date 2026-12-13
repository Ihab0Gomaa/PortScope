"""Comparison queries for two imported Nmap scan snapshots."""

from __future__ import annotations

import sqlite3

from app.config import DB_PATH as DEFAULT_DATABASE_PATH
from app.repositories.tag_repository import normalize_mac


def compute_diff(old_id, new_id, *, database_path=None):
    """Return host and port differences, matching each port by protocol and number."""
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
    try:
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

        def load_macs(session_id, ip):
            cur.execute(
                """
                SELECT DISTINCT mac_addr FROM scan_results
                WHERE session_id = ? AND ip = ?
                """,
                (session_id, ip),
            )
            values = sorted({
                clean(row[0])
                for row in cur.fetchall()
                if normalize_mac(row[0])
            })
            return {normalize_mac(value) for value in values}, values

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
        identity_mismatches = []

        # New and missing hosts are reported separately above. Compare port
        # details only for IP addresses present in both snapshots so one host
        # is not counted again as a list of added or removed ports.
        for ip in sorted(new_hosts.intersection(old_hosts)):
            old_mac_keys, old_mac_values = load_macs(old_id, ip)
            new_mac_keys, new_mac_values = load_macs(new_id, ip)

            # Do not attribute port changes to the same device when both
            # snapshots provide MAC data and their recorded identities differ.
            # If either snapshot lacks MAC data, retain the existing IP fallback.
            if old_mac_keys and new_mac_keys and old_mac_keys != new_mac_keys:
                identity_mismatches.append({
                    "ip": ip,
                    "old_macs": old_mac_values,
                    "new_macs": new_mac_values,
                })
                continue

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


        return {
            "added_hosts": sorted(added_hosts),
            "removed_hosts": sorted(removed_hosts),
            "identity_mismatches": identity_mismatches,
            "port_changes": port_changes,
        }


    finally:
        conn.close()

def get_detailed_port_info(old_id, new_id, ip, port, protocol=None, *, database_path=None):
    """Fetch the matching port from both scans, optionally scoped by protocol."""
    database_path = database_path or DEFAULT_DATABASE_PATH
    conn = sqlite3.connect(database_path)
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
