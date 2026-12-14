"""Routes for managing reusable device and service tags."""

import sqlite3
from math import ceil

from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.config import DB_PATH

bp = Blueprint("tagging", __name__)

TAGS_PER_PAGE = 50
MAX_SEARCH_LENGTH = 80


def _tag_page_url(page, search_query=""):
    """Build a safe return URL after saving the currently displayed page."""
    values = {"page": page}
    if search_query:
        values["q"] = search_query
    return url_for("tagging.tag_inventory", **values)


@bp.route("/tag_inventory", methods=["GET", "POST"])
def tag_inventory():
    """View, search, paginate, and maintain saved device/service tags."""
    if request.method == "POST":
        try:
            total_rows = int(request.form.get("total_rows", "0"))
            return_page = max(1, int(request.form.get("return_page", "1")))
        except (TypeError, ValueError):
            flash("The submitted tag form was invalid. Please try again.", "danger")
            return redirect(url_for("tagging.tag_inventory"))

        search_query = (request.form.get("return_query") or "").strip()[:MAX_SEARCH_LENGTH]
        form_action = request.form.get("form_action", "update")

        if total_rows < 0 or total_rows > TAGS_PER_PAGE:
            flash(
                f"Only {TAGS_PER_PAGE} tag entries can be saved at one time. "
                "Use the page controls to edit another group.",
                "warning",
            )
            return redirect(_tag_page_url(return_page, search_query))

        updates = []
        inserts = []
        deletes = []
        validation_errors = []

        for index in range(1, total_rows + 1):
            original_ip = request.form.get(f"original_ip_{index}", "").strip()
            original_mac = request.form.get(f"original_mac_{index}", "").strip()
            new_ip = request.form.get(f"ip_{index}", "").strip()
            new_mac = request.form.get(f"mac_{index}", "").strip()
            device_tag = request.form.get(f"device_tag_{index}", "").strip()
            service_tag = request.form.get(f"service_tag_{index}", "").strip()

            has_values = any((new_ip, new_mac, device_tag, service_tag))
            if not has_values:
                continue

            if original_ip:
                if not new_ip:
                    validation_errors.append(f"Row {index}: an IP address is required.")
                elif not device_tag and not service_tag:
                    # Clearing both labels removes the saved inventory entry.
                    deletes.append((original_ip, original_mac))
                else:
                    updates.append(
                        (new_ip, new_mac, device_tag, service_tag, original_ip, original_mac)
                    )
            elif not new_ip:
                validation_errors.append(f"Row {index}: enter an IP address for the new tag.")
            elif not device_tag and not service_tag:
                validation_errors.append(f"Row {index}: add a device tag or a service tag.")
            else:
                inserts.append((new_ip, new_mac, device_tag, service_tag))

        if validation_errors:
            flash(" ".join(validation_errors), "warning")
            return redirect(_tag_page_url(return_page, search_query))

        if not updates and not inserts and not deletes:
            flash("There are no tag changes to save.", "info")
            return redirect(_tag_page_url(return_page, search_query))

        conn = sqlite3.connect(DB_PATH, timeout=10.0)
        try:
            conn.execute("BEGIN IMMEDIATE")

            for original_ip, original_mac in deletes:
                conn.execute(
                    """
                    DELETE FROM global_tags
                    WHERE ip = ? AND COALESCE(mac_addr, '') = ?
                    """,
                    (original_ip, original_mac),
                )

            for values in updates:
                conn.execute(
                    """
                    UPDATE global_tags
                    SET ip = ?, mac_addr = ?, device_tag = ?, service_tag = ?
                    WHERE ip = ? AND COALESCE(mac_addr, '') = ?
                    """,
                    values,
                )

            for values in inserts:
                conn.execute(
                    """
                    INSERT INTO global_tags (ip, mac_addr, device_tag, service_tag)
                    VALUES (?, ?, ?, ?)
                    """,
                    values,
                )

            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
            flash(
                "A tag entry with the same IP and MAC already exists. "
                "Review the inventory and try again.",
                "warning",
            )
            return redirect(_tag_page_url(return_page, search_query))
        except sqlite3.Error:
            conn.rollback()
            flash("The tag changes could not be saved. Check the application logs.", "danger")
            return redirect(_tag_page_url(return_page, search_query))
        finally:
            conn.close()

        if form_action == "create":
            flash("New tag entry added successfully.", "success")
            return redirect(url_for("tagging.tag_inventory"))

        flash(
            f"Saved {len(updates)} tag entr{'y' if len(updates) == 1 else 'ies'}"
            f"; removed {len(deletes)} empty entr{'y' if len(deletes) == 1 else 'ies'}.",
            "success",
        )
        return redirect(_tag_page_url(return_page, search_query))

    search_query = (request.args.get("q") or "").strip()[:MAX_SEARCH_LENGTH]
    try:
        requested_page = max(1, int(request.args.get("page", "1")))
    except (TypeError, ValueError):
        requested_page = 1

    where_sql = """
        WHERE (TRIM(COALESCE(gt.device_tag, '')) <> ''
            OR TRIM(COALESCE(gt.service_tag, '')) <> '')
    """
    query_values = []
    if search_query:
        where_sql += """
            AND (
                gt.ip LIKE ? COLLATE NOCASE
                OR COALESCE(gt.mac_addr, '') LIKE ? COLLATE NOCASE
                OR COALESCE(gt.device_tag, '') LIKE ? COLLATE NOCASE
                OR COALESCE(gt.service_tag, '') LIKE ? COLLATE NOCASE
            )
        """
        pattern = f"%{search_query}%"
        query_values = [pattern, pattern, pattern, pattern]

    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    try:
        total_entries = conn.execute(
            f"SELECT COUNT(*) FROM global_tags AS gt {where_sql}",
            query_values,
        ).fetchone()[0]

        total_pages = max(1, ceil(total_entries / TAGS_PER_PAGE))
        current_page = min(requested_page, total_pages)
        offset = (current_page - 1) * TAGS_PER_PAGE

        tagged_hosts = conn.execute(
            f"""
            SELECT
                gt.ip,
                COALESCE(gt.mac_addr, '') AS mac_addr,
                COALESCE(gt.device_tag, '') AS device_tag,
                COALESCE(gt.service_tag, '') AS service_tag
            FROM global_tags AS gt
            {where_sql}
            ORDER BY gt.ip, gt.mac_addr
            LIMIT ? OFFSET ?
            """,
            [*query_values, TAGS_PER_PAGE, offset],
        ).fetchall()
    finally:
        conn.close()

    first_entry = offset + 1 if total_entries else 0
    last_entry = offset + len(tagged_hosts)

    return render_template(
        "tag_inventory.html",
        tagged_hosts=tagged_hosts,
        total_entries=total_entries,
        current_page=current_page,
        total_pages=total_pages,
        search_query=search_query,
        first_entry=first_entry,
        last_entry=last_entry,
    )


# ---------------------------------------
#  Delete Tag Entry
# ---------------------------------------
@bp.route("/delete_tag", methods=["POST"])
def delete_tag():
    """Delete a global tag entry by IP and/or MAC."""
    ip = request.form.get("ip", "").strip()
    mac = request.form.get("mac", "").strip().upper().replace(":", "").replace("-", "")
    deleted_target = ""

    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    try:
        cursor = conn.cursor()
        if ip and mac:
            cursor.execute(
                """
                DELETE FROM global_tags
                WHERE ip = ?
                  AND REPLACE(REPLACE(UPPER(mac_addr), ':', ''), '-', '') = ?
                """,
                (ip, mac),
            )
            deleted_target = f"{ip} / {mac}"
        elif ip:
            cursor.execute("DELETE FROM global_tags WHERE ip = ?", (ip,))
            deleted_target = f"{ip} / all MACs"
        elif mac:
            cursor.execute(
                """
                DELETE FROM global_tags
                WHERE REPLACE(REPLACE(UPPER(mac_addr), ':', ''), '-', '') = ?
                """,
                (mac,),
            )
            deleted_target = f"[no IP] / {mac}"
        else:
            flash("No IP or MAC was provided for deletion.", "danger")
            return redirect(url_for("tagging.tag_inventory"))

        deleted = cursor.rowcount
        conn.commit()
    finally:
        conn.close()

    if deleted:
        flash(f"Deleted {deleted} tag entr{'y' if deleted == 1 else 'ies'} for {deleted_target}.", "success")
    else:
        flash(f"No matching tags were found for {deleted_target}.", "warning")

    return redirect(url_for("tagging.tag_inventory"))
