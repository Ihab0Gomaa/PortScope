# parse2_nmap.py
# ------------------------
# Parses Nmap XML scan results and inserts them into the database,
# including risk scoring, tagging, and OS/service details.
# ------------------------

import inspect
import sys
import os
import re
import sqlite3
import xml.etree.ElementTree as ET
from datetime import datetime

# Project-specific utility imports
from app.config import DB_PATH, LOG_DIR
from app.utils.db_utils import init_db, set_tag, normalize_mac
from app.utils.risk_utils import compute_row_risk_score
from app.utils.tag_suggestions import suggest_tags
import logging

# ----------------------------------------
# Logger Setup
# ----------------------------------------

logger = logging.getLogger("parser_logger")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    log_dir = LOG_DIR
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "parser.log")
    file_handler = logging.FileHandler(log_file, mode="a", encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

# ----------------------------------------
# Project path setup
# ----------------------------------------

# Use the same configured absolute database path as the rest of the application.
# This prevents the parser from silently creating a second database when its
# process is started from a working directory other than the project root.
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

# ----------------------------------------
# Helper functions for tag retrieval
# ----------------------------------------

def get_existing_tags(cursor, session_id, ip):
    """Fetch session-local tags for this scan session and IP only."""
    cursor.execute(
        """
        SELECT tag_type, tag_value
        FROM tags
        WHERE session_id = ? AND ip = ?
        """,
        (session_id, ip),
    )
    return {row[0]: row[1] for row in cursor.fetchall()}


def get_existing_global_tags(cursor, ip, mac=None):
    """Fetch global tags for the exact IP and normalized MAC identity."""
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
        (ip, normalize_mac(mac)),
    )
    row = cursor.fetchone()
    return {
        "device": row[0] if row and row[0] else None,
        "service": row[1] if row and row[1] else None,
    }

# ----------------------------------------
# OS and uptime extraction
# ----------------------------------------

def extract_os_info(host):
    """Extract OS match name and CPE from the host element."""
    os_elem = host.find("os")
    os_match = ""
    cpe = ""
    if os_elem is not None:
        osmatch_elem = os_elem.find("osmatch")
        if osmatch_elem is not None:
            os_match = osmatch_elem.attrib.get("name", "")
            cpe_elem = osmatch_elem.find("cpe")
            if cpe_elem is not None:
                cpe = cpe_elem.text
    return os_match, cpe

def extract_uptime_info(host):
    """Extract uptime (in seconds) and last boot time if available."""
    uptime = ""
    last_boot = ""
    uptime_elem = host.find("uptime")
    if uptime_elem is not None:
        uptime = uptime_elem.attrib.get("seconds", "")
        last_boot = uptime_elem.attrib.get("lastboot", "")
    return uptime, last_boot

# ----------------------------------------
# Script output parser (port level)
# ----------------------------------------

def parse_scripts(port):
    """Concatenate script output strings from <script> tags in a port."""
    outputs = [s.attrib.get("output", "") for s in port.findall("script")]
    return "; ".join(outputs)

def extract_host_ip(host):
    """Prefer IPv4, then retain IPv6 instead of collapsing the host to 'unknown'."""
    for address_type in ("ipv4", "ipv6"):
        address = host.find(f"address[@addrtype='{address_type}']")
        if address is not None:
            value = (address.attrib.get("addr") or "").strip()
            if value:
                return value
    return "unknown"


def extract_scan_type(root, filename):
    """Use Nmap's scaninfo metadata, falling back to the historical filename convention."""
    scan_types = {
        (element.attrib.get("type") or "").strip().lower()
        for element in root.findall("scaninfo")
        if (element.attrib.get("type") or "").strip()
    }
    if len(scan_types) == 1:
        return next(iter(scan_types))
    if len(scan_types) > 1:
        return "mixed"

    parts = os.path.splitext(os.path.basename(filename))[0].split("_")
    if (
        len(parts) >= 3
        and parts[0].lower() == "scan"
        and not re.fullmatch(r"\d{8}(?:T|-)\d{6}", parts[1])
    ):
        return parts[1]
    return "custom"


# ----------------------------------------
# Database insert
# ----------------------------------------

def insert_scan_result(session_id, entry, cursor, risk_score=0):
    """Insert parsed host/port/service details into the scan_results table."""
    cursor.execute("""
        INSERT INTO scan_results (
            session_id, ip, hostname, mac_addr, vendor,
            protocol, port, state, service, product,
            version, os, cpe, uptime, last_boot, script, risk_score
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        session_id, entry["ip"], entry["hostname"], entry["mac_addr"], entry["vendor"],
        entry["protocol"], entry["port"], entry["state"], entry["service"], entry["product"],
        entry.get("version", ""), entry.get("os", ""), entry.get("cpe", ""),
        entry.get("uptime", ""), entry.get("last_boot", ""), entry.get("script", ""), risk_score
    ))

# ----------------------------------------
# Main parsing logic
# ----------------------------------------

def parse_and_insert(xml_path, log_path=None):
    """
    Main function to parse the XML file and insert data into the DB.

    Args:
        xml_path (str): Path to the Nmap XML scan file.
        log_path (str): Optional path to a corresponding log file.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    init_db()

    # Parse XML file
    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except ET.ParseError as e:
        logger.error(f"❌ XML Parse Error: {e}")
        conn.close()
        return
    except Exception as e:
        logger.error(f"❌ Unexpected Error: {e}")
        conn.close()
        return

    # Prefer Nmap scaninfo metadata. The filename remains a fallback for
    # older exports and synthetic XML fixtures without scaninfo.
    filename = os.path.basename(xml_path)
    filename_stem = os.path.splitext(filename)[0]
    parts = filename_stem.split("_")
    scan_type = extract_scan_type(root, filename)

    # The XML's own startstr is the scan time. Prefer it over the filename,
    # because the upload workflow appends a second timestamp when saving files.
    timestamp = None
    startstr = root.attrib.get("startstr", "").strip()
    start_match = re.fullmatch(
        r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\\s+"
        r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+"
        r"(\\d{1,2})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+(\\d{4})",
        startstr,
    )
    if start_match:
        month_numbers = {
            "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
            "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
        }
        month_name, day, hour, minute, second, year = start_match.groups()
        try:
            timestamp = datetime(
                int(year), month_numbers[month_name], int(day),
                int(hour), int(minute), int(second)
            ).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            timestamp = None

    # Keep filename timestamp support for older exports and test fixtures
    # that do not include Nmap's original scan start string.
    if timestamp is None:
        timestamp_tokens = [
            part for part in parts
            if re.fullmatch(r"\\d{8}(?:T|-)\\d{6}", part)
        ]
        if timestamp_tokens:
            timestamp_token = timestamp_tokens[-1]
            timestamp_format = "%Y%m%dT%H%M%S" if "T" in timestamp_token else "%Y%m%d-%H%M%S"
            timestamp = datetime.strptime(timestamp_token, timestamp_format).strftime("%Y-%m-%d %H:%M:%S")
        else:
            # Retain compatibility with older direct parser inputs that used
            # scan_<type>_<timestamp> without a generated UUID suffix.
            timestamp = parts[-1].replace("T", " ") if len(parts) >= 3 else datetime.now().isoformat(timespec="seconds")

    # Read log text if provided
    log_text = ""
    if log_path and os.path.exists(log_path):
        try:
            with open(log_path, "r", encoding="utf-8") as f:
                log_text = f.read()
        except Exception as e:
            logger.warning(f"⚠️ Failed to read log file {log_path}: {e}")

    # Insert session metadata into DB
    logger.info(f"Inserting scan session: {timestamp}, type={scan_type}, file={xml_path}")
    try:
        cursor.execute("""
            INSERT INTO scan_sessions (timestamp, scan_type, xml_path, log_path, log_text)
            VALUES (?, ?, ?, ?, ?)
        """, (timestamp, scan_type, xml_path, log_path, log_text))
        session_id = cursor.lastrowid
    except Exception as e:
        logger.error(f"❌ Failed to insert scan session: {e}")
        conn.close()
        return

    if not session_id:
        logger.error("❌ session_id is None after insert")
        conn.close()
        return

    total_device_tags = 0
    total_service_tags = 0

    # Loop through all <host> elements in the scan
    for host in root.findall("host"):
        if host.find("status") is not None and host.find("status").attrib.get("state") != "up":
            continue

        # IP and MAC address extraction
        addr_ip = extract_host_ip(host)

        mac = host.find("address[@addrtype='mac']")
        mac_addr = mac.attrib.get("addr") if mac is not None else None
        vendor = mac.attrib.get("vendor") if mac is not None else None

        # Hostname extraction
        hostnames = host.find("hostnames")
        hostname = ""
        if hostnames is not None:
            name_elem = hostnames.find("hostname")
            if name_elem is not None:
                hostname = name_elem.attrib.get("name", "")

        # OS and uptime info
        os_match, cpe = extract_os_info(host)
        uptime, last_boot = extract_uptime_info(host)

        # Check for preexisting tags
        session_tags = get_existing_tags(cursor, session_id, addr_ip)
        global_tags = get_existing_global_tags(cursor, addr_ip, mac_addr)
        tagged = False

        ports_elem = host.find("ports")
        port_found = False

        if ports_elem is not None:
            for port in ports_elem.findall("port"):
                # Basic port metadata
                state_elem = port.find("state")
                state = state_elem.attrib.get("state", "") if state_elem is not None else ""
                protocol = port.attrib.get("protocol", "")
                port_id = int(port.attrib.get("portid", "0"))

                # Service identification
                service_elem = port.find("service")
                service = service_elem.attrib.get("name", "") if service_elem is not None else ""
                product = service_elem.attrib.get("product", "") if service_elem is not None else ""
                version = service_elem.attrib.get("version", "") if service_elem is not None else ""

                # Script output (e.g. banners)
                script_output = parse_scripts(port)

                # Optional: Suggest tags if not already tagged
                if not tagged:
                    device_tag, service_tag = suggest_tags(addr_ip, port_id, service, mac_vendor=vendor, os_match=os_match)
                    if device_tag and not session_tags.get("device") and not global_tags.get("device"):
                        set_tag(session_id, addr_ip, mac_addr, "device", device_tag, cursor)
                        total_device_tags += 1
                    if service_tag and not session_tags.get("service") and not global_tags.get("service"):
                        set_tag(session_id, addr_ip, mac_addr, "service", service_tag, cursor)
                        total_service_tags += 1
                    tagged = True

                # Risk score computation
                risk = compute_row_risk_score(port_id, service) if (state or "").lower() == "open" else 0
                logger.debug(f"📊 RISK DEBUG: {addr_ip} {port_id}/{service} => {risk}")

                # Assemble entry and insert
                entry = {
                    "ip": addr_ip, "hostname": hostname, "mac_addr": mac_addr, "vendor": vendor,
                    "protocol": protocol, "port": port_id, "state": state, "service": service,
                    "product": product, "version": version, "os": os_match, "cpe": cpe,
                    "uptime": uptime, "last_boot": last_boot, "script": script_output
                }

                insert_scan_result(session_id, entry, cursor, risk_score=risk)
                port_found = True

        # Fallback entry if no ports were parsed
        if not port_found:
            entry = {
                "ip": addr_ip, "hostname": hostname, "mac_addr": mac_addr, "vendor": vendor,
                "protocol": "", "port": None, "state": "filtered",
                "service": "All ports filtered or closed", "product": "", "version": "",
                "os": os_match, "cpe": cpe, "uptime": uptime, "last_boot": last_boot, "script": ""
            }
            risk = 0
            insert_scan_result(session_id, entry, cursor, risk_score=risk)

    conn.commit()
    conn.close()
    logger.info(f"✅ Parsed: {xml_path} | Device tags: {total_device_tags}, Service tags: {total_service_tags}")
    return session_id

# ----------------------------------------
# CLI interface for direct execution
# ----------------------------------------

if __name__ == "__main__":
    if len(sys.argv) < 2:
        logger.error("Usage: python3 parse2_nmap.py <scanfile.xml> [optional_logfile.txt]")
        sys.exit(1)

    xml_path = os.path.abspath(sys.argv[1])

    if len(sys.argv) > 2:
        log_path = sys.argv[2]
    else:
        # Infer log file path from XML file name
        xml_filename = os.path.basename(xml_path)
        log_filename = xml_filename.replace("scan_", "log_").replace(".xml", ".txt")
        log_path = os.path.join(os.path.dirname(xml_path), log_filename)

        if not os.path.exists(log_path):
            logger.warning(f"⚠️ Log file inferred as {log_path} but does not exist yet.")

    logger.info(f"Parsing XML: {xml_path} with log file: {log_path}")

    try:
        session_id = parse_and_insert(xml_path, log_path)
    except Exception as e:
        logger.error(f"❌ Unexpected error during parsing: {e}")
        print("ERROR:NO_SESSION_ID")
        sys.stdout.flush()
        sys.exit(1)

    if session_id:
        print(session_id)
    else:
        print("ERROR:NO_SESSION_ID")

