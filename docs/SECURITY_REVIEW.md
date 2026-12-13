# Security review rules

## Purpose and scope

PortScope's security review produces conservative observations from evidence contained in an imported Nmap XML scan. It does not detect malware, denial-of-service activity, successful intrusions, or vulnerabilities. A scan result alone does not provide enough evidence for those conclusions.

## Rule: TELNET_OPEN

| Field | Definition |
|---|---|
| Rule ID | `TELNET_OPEN` |
| Trigger | Nmap row state is `open`, protocol is `tcp`, and detected service label is `telnet` (case-insensitive). |
| Result | A service-exposure observation marked **Needs review**. |
| Evidence | Host IP, port, TCP protocol, open state, and Nmap service label. |
| Recommendation | Confirm that remote terminal access is required. If not required, disable the service. If required, restrict access using an appropriate packet-filter firewall rule for the reported destination and TCP port. |

The rule accepts a non-standard TCP port when Nmap explicitly identifies the service as Telnet. It does **not** infer Telnet merely because TCP port 23 is open. Closed, filtered, UDP, or differently identified services do not match this rule.

## Textbook basis

- *DR. Nesma, Network Security*, Chapter 4, printed pages 230–231: discusses unnecessary default services and specifically warns against leaving Telnet active on most computers because it is vulnerable to outside attacks.
- *DR. Nesma, Network Security*, Chapter 8, printed page 479: describes packet-filter firewall decisions based on source/destination IP addresses, source/destination ports, and protocol; its example blocks incoming Telnet traffic on port 23.

## Limitations

- This finding is not proof of a vulnerability, successful attack, unauthorized access, or misconfiguration.
- The scan does not tell PortScope whether the service is required for the environment.
- The XML does not reveal the firewall's actual policy or prove whether a rule is enforced.
- An empty findings list means only that no rule in the current limited catalog matched. It is not a clean bill of health.
- The rule uses Nmap's service label as evidence; it does not perform its own service detection.

## Test coverage

Unit tests cover open Telnet, non-open states, missing/different service labels, non-standard TCP ports, UDP, duplicate rows, and deterministic ordering. The HTTP smoke test verifies that an open Telnet observation is rendered on the real scan-details page using an isolated synthetic fixture.
