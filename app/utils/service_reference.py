"""Textbook-aligned reference notes for selected well-known network ports.

The book's Chapter 3, Case Project 3-1 asks students to explain common port
numbers and services. This module adds context to imported records only; it
does not identify services from port numbers or determine vulnerabilities.
"""

from __future__ import annotations


# The listed ports are the six examples named by Case Project 3-1.
# Descriptions are concise user-facing summaries of their customary roles.
_PORT_REFERENCES = {
    (20, "tcp"): {
        "service_title": "FTP data transfer",
        "iana_name": "ftp-data",
        "aliases": {"ftp-data"},
        "description": "Traditionally carries file data during an FTP transfer.",
    },
    (21, "tcp"): {
        "service_title": "FTP control",
        "iana_name": "ftp",
        "aliases": {"ftp"},
        "description": "Carries FTP control commands between a client and server.",
    },
    (23, "tcp"): {
        "service_title": "Telnet remote login",
        "iana_name": "telnet",
        "aliases": {"telnet"},
        "description": "A legacy protocol for remote terminal sessions.",
    },
    (25, "tcp"): {
        "service_title": "SMTP mail transfer",
        "iana_name": "smtp",
        "aliases": {"smtp"},
        "description": "Used to transfer email between mail systems.",
    },
    (53, "tcp"): {
        "service_title": "DNS name service",
        "iana_name": "domain",
        "aliases": {"domain", "dns"},
        "description": "Used for Domain Name System queries and responses over TCP.",
    },
    (53, "udp"): {
        "service_title": "DNS name service",
        "iana_name": "domain",
        "aliases": {"domain", "dns"},
        "description": "Used for Domain Name System queries and responses over UDP.",
    },
    (110, "tcp"): {
        "service_title": "POP3 mail retrieval",
        "iana_name": "pop3",
        "aliases": {"pop3"},
        "description": "Used by email clients to retrieve messages from a mailbox.",
    },
}


def get_service_reference(port, protocol, detected_service=""):
    """Return contextual reference data for a supported port/protocol pair.

    The Nmap service label is kept separate from the registered/common port
    reference. A mismatch or missing label is reported neutrally, never treated
    as proof that a different service or a vulnerability is present.
    """
    try:
        normalized_port = int(port)
    except (TypeError, ValueError):
        return None

    normalized_protocol = str(protocol or "").strip().lower()
    reference = _PORT_REFERENCES.get((normalized_port, normalized_protocol))
    if reference is None:
        return None

    detected = str(detected_service or "").strip().lower()
    if not detected:
        detection_state = "not_reported"
        detection_note = "Nmap did not provide a service name for this result."
    elif detected in reference["aliases"]:
        detection_state = "consistent"
        detection_note = "The Nmap service label is consistent with this common port assignment."
    else:
        detection_state = "different"
        detection_note = (
            f"Nmap reported '{detected_service}'. The port number alone cannot "
            "confirm or override that service identification."
        )

    return {
        "port": normalized_port,
        "protocol": normalized_protocol,
        "service_title": reference["service_title"],
        "iana_name": reference["iana_name"],
        "description": reference["description"],
        "detected_service": detected_service or "",
        "detection_state": detection_state,
        "detection_note": detection_note,
    }


def get_textbook_reference_ports():
    """Return the six textbook port numbers in their printed order."""
    return (20, 21, 23, 25, 53, 110)
