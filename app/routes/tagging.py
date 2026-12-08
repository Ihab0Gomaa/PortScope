# app/routes/tagging.py

# ---------------------------------------
#  Flask Blueprint Setup for Tagging
# ---------------------------------------
from flask import Blueprint, render_template, request, redirect, flash, url_for
from app.config import DB_PATH
import sqlite3

bp = Blueprint("tagging", __name__)

# ---------------------------------------
#  View + Update Tag Inventory Page
# ---------------------------------------
@bp.route("/tag_inventory", methods=["GET", "POST"])
def tag_inventory():
    """View and maintain saved device/service tags."""
    if request.method == "POST":
        try:
            total_rows = int(request.form.get("total_rows", "0"))
        except (TypeError, ValueError):
            flash("The submitted tag form was invalid. Please try again.", "danger")
            return redirect(url_for("tagging.tag_inventory"))

        if total_rows < 0 or total_rows > 200:
            flash("The submitted tag form contains an invalid number of rows.", "danger")
            return redirect(url_for("tagging.tag_inventory"))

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
            return redirect(url_for("tagging.tag_inventory"))

        if not updates and not inserts and not deletes:
            flash("There are no tag changes to save.", "info")
            return redirect(url_for("tagging.tag_inventory"))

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
                "A tag entry with the same IP and MAC already exists. Review the inventory and try again.",
                "warning",
            )
            return redirect(url_for("tagging.tag_inventory"))
        except sqlite3.Error:
            conn.rollback()
            flash("The tag changes could not be saved. Check the application logs.", "danger")
            return redirect(url_for("tagging.tag_inventory"))
        finally:
            conn.close()

        flash(
            f"Saved {len(updates) + len(inserts)} tag entr{'y' if len(updates) + len(inserts) == 1 else 'ies'}"
            f"; removed {len(deletes)} empty entr{'y' if len(deletes) == 1 else 'ies'}.",
            "success",
        )
        return redirect(url_for("tagging.tag_inventory"))

    conn = sqlite3.connect(DB_PATH)
    try:
        tagged_hosts = conn.execute(
            """
            SELECT
                gt.ip,
                COALESCE(gt.mac_addr, '') AS mac_addr,
                COALESCE(gt.device_tag, '') AS device_tag,
                COALESCE(gt.service_tag, '') AS service_tag
            FROM global_tags AS gt
            WHERE TRIM(COALESCE(gt.device_tag, '')) <> ''
               OR TRIM(COALESCE(gt.service_tag, '')) <> ''
            ORDER BY gt.ip, gt.mac_addr
            """
        ).fetchall()
    finally:
        conn.close()

    return render_template("tag_inventory.html", tagged_hosts=tagged_hosts)

# ---------------------------------------
#  Delete Tag Entry
# ---------------------------------------
@bp.route("/delete_tag", methods=["POST"])
def delete_tag():
    """
    Deletes a global tag entry from global_tags.
    Supports:
      - IP + MAC (exact match)
      - IP only (all tags for IP)
      - MAC only (all tags with matching MAC, loose match)
    MAC addresses are normalized for loose comparison.
    """
    ip = request.form.get("ip", "").strip()
    mac = request.form.get("mac", "").strip().upper().replace(":", "").replace("-", "")
    deleted = 0
    deleted_target = ""

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    if ip and mac:
        # Delete specific (IP + MAC), loose MAC match
        cursor.execute("""
            DELETE FROM global_tags 
            WHERE ip = ?
              AND REPLACE(REPLACE(UPPER(mac_addr), ':', ''), '-', '') = ?
        """, (ip, mac))
        deleted_target = f"{ip} / {mac}"

    elif ip:
        # Delete all tags for IP
        cursor.execute("""
            DELETE FROM global_tags 
            WHERE ip = ?
        """, (ip,))
        deleted_target = f"{ip} / all MACs"

    elif mac:
        # Delete all tags for matching MAC only
        cursor.execute("""
            DELETE FROM global_tags 
            WHERE REPLACE(REPLACE(UPPER(mac_addr), ':', ''), '-', '') = ?
        """, (mac,))
        deleted_target = f"[no IP] / {mac}"

    else:
        conn.close()
        flash("❌ No IP or MAC provided for deletion", "danger")
        return redirect(url_for("tagging.tag_inventory"))

    deleted = cursor.rowcount
    conn.commit()
    conn.close()

    if deleted:
        flash(f"🗑 Deleted {deleted} tag(s) for {deleted_target}", "success")
    else:
        flash(f"⚠️ No matching tags found for {deleted_target}", "warning")

    return redirect(url_for("tagging.tag_inventory"))

