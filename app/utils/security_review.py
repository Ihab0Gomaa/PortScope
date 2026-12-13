"""Conservative, evidence-based security observations for Nmap XML results.

Rules are intentionally narrow. They describe service exposure that merits
human review; they do not claim to detect compromise or prove vulnerabilities.
"""

from __future__ import annotations


def build_security_findings(scan_rows):
    """Build deterministic findings from rows returned by get_scan_details.

    A Telnet finding requires all three pieces of evidence:
    - the imported row is explicitly in the open state;
    - the transport protocol is TCP;
    - Nmap identified the service label as Telnet.

    The port number alone is never enough to identify Telnet.
    """
    findings = []
    seen = set()

    for row in scan_rows:
        ip = str(row[0] or "").strip()
        protocol = str(row[1] or "").strip().lower()
        port = row[2]
        state = str(row[3] or "").strip().lower()
        service = str(row[4] or "").strip().lower()

        if state != "open" or protocol != "tcp" or service != "telnet":
            continue

        identity = (ip, protocol, port, service)
        if identity in seen:
            continue
        seen.add(identity)

        findings.append({
            "rule_id": "TELNET_OPEN",
            "severity": "review",
            "severity_label": "Needs review",
            "category": "Service exposure",
            "title": "Telnet service is open",
            "host_ip": ip or "Unknown host",
            "port": port,
            "protocol": "TCP",
            "service": "Telnet",
            "evidence": (
                f"Nmap reported {ip or 'an unknown host'}:{port}/TCP as open "
                "and identified the service as Telnet."
            ),
            "why_it_matters": (
                "The textbook explains that Telnet should not be active on most "
                "computers because it is vulnerable to outside attacks."
            ),
            "recommendation": (
                "Confirm that remote terminal access is required. If it is not, "
                "disable the service. If it is required, restrict access using "
                "an appropriate packet-filter firewall rule for the reported "
                "destination and TCP port."
            ),
            "source_reference": (
                "DR. Nesma, Network Security, Chapter 4, pp. 230–231; "
                "Chapter 8, p. 479."
            ),
            "limitation": (
                "This is a service-exposure observation, not proof of a "
                "vulnerability, successful attack, or unauthorized access. "
                "The imported scan does not reveal the host's business need "
                "or its actual firewall rules."
            ),
        })

    return sorted(
        findings,
        key=lambda item: (item["host_ip"], item["port"] if item["port"] is not None else -1),
    )
