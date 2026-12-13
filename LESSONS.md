# PortScope — Engineering Notes

## Project origin

PortScope is a customized adaptation of [Nmap Dashboard by Yair Martinez](https://github.com/yairemartinez/nmap_dashboard). The upstream MIT license and copyright attribution are retained. The repository history records the changes made while narrowing and improving the application for its current purpose.

## Current project scope

PortScope is a local application for reviewing existing Nmap XML exports. It does not execute Nmap, perform live scans, or connect to scanned hosts.

The application focuses on four connected tasks:

1. Import and validate an Nmap XML file.
2. Review hosts, ports, services, metadata, tags, and a transparent learning-oriented risk indicator.
3. Compare two saved XML snapshots and identify recorded differences.
4. Maintain reusable device and service labels.

The project intentionally excludes a live scanner, a separate device registry, PDF export, user accounts, multi-user roles, and automated alerting.

## Textbook alignment

The first domain-specific feature is based on *DR. Nesma's Network Security* textbook, Chapter 3, Case Project 3-1 (printed page 216), which asks students to explain common network port numbers and services and names ports 20, 21, 23, 25, 53, and 110. The scan-detail page provides concise reference notes for these ports. It displays the customary service role alongside, but separately from, the service label reported in Nmap XML.

The port reference is educational context only. A registered port number does not prove which service is running, and it does not prove that a vulnerability exists. PortScope does not change the existing heuristic risk score based on this reference data. The service-name and port assignments are checked against the [IANA Service Name and Transport Protocol Port Number Registry](https://www.iana.org/assignments/service-names-port-numbers).

## Evidence-based security review

The first security-review rule reports an open Telnet service only when the imported Nmap row is explicitly open over TCP and Nmap identifies the service as Telnet. It does not infer Telnet from port 23 alone. The observation is based on *DR. Nesma's Network Security*, Chapter 4, printed pages 230–231, which discusses services that are enabled by default and states that Telnet should not be active on most computers because of exposure to outside attacks. Chapter 8, printed page 479, demonstrates a packet-filter firewall rule that blocks incoming Telnet traffic on port 23.

The finding asks the user to verify business need and firewall policy. It is not a vulnerability verdict or an attack detector. An imported Nmap XML file does not reveal whether a service is required, whether firewall rules are effective, or whether a host has been compromised. If no supported rule matches, the interface explicitly avoids presenting that as proof of security.

## Tag repository separation

Device and service tag persistence lives in `app/repositories/tag_repository.py`. The functions own tag-specific SQL and the identity rules for global tags (IP plus normalized MAC) and session tags (session ID plus IP). `app/utils/db_utils.py` retains small compatibility functions that pass its currently configured database path to the repository, so existing routes, parser code, and isolated database tests can be migrated incrementally without changing behavior.

## Import workflow separation

The HTTP upload route is intentionally kept thin. It validates the presence of the uploaded file, calls the Nmap import service, and translates service outcomes into user-facing messages. The import service owns XML validation, duplicate-content checking, safe file naming, file persistence, parser-process execution, cleanup after failures, and upload-history registration. The existing parser remains a separate process during this refactor so parser failures cannot leave a database connection open inside the Flask web process.

## Engineering decisions and lessons

### XML parsing and validation

Nmap XML is structured data with nested hosts, addresses, ports, service details, and optional script output. The import pipeline validates the uploaded file before parsing it, rejects malformed or unsupported XML, enforces a 10 MB limit, rejects entity declarations, and avoids importing identical XML content twice.

### Data storage

SQLite stores scan sessions, parsed result rows, upload history, and local/global tag records. Explicit database paths make it possible to isolate tests and keep normal user data outside the source directory.

### Data identity and comparison

A device is not identified by IP alone. Where MAC data is available, tag matching considers the IP/MAC identity and normalizes common MAC formatting differences. Port comparison also includes protocol, so the same numeric port under TCP and UDP is treated as two separate records.

### Heuristic risk indicator

The displayed score is a small, documented project heuristic. It is not CVSS, does not establish that a vulnerability exists, and only assigns non-zero scores to open-port rows. The formula and configured weights are documented in [Risk Methodology](docs/RISK_METHODOLOGY.md).

### Interface organization

The shared layout provides a small top navigation for Dashboard, Compare, and Tags. The dashboard keeps XML import, summary counts, and saved sessions together. Scan details group records by device identity and reveal technical metadata only when requested. Comparison pages show the differences first and keep field-level information in a separate detail view. The tag inventory keeps saved entries and the add-entry form distinct. The log page presents the imported scan's original output in a readable text view.

The interface uses the existing Bootstrap and Jinja stack. Styling is intentionally restrained: a light background, a compact navigation bar, consistent forms and tables, and a small set of status colors. No charting or front-end framework is required for the current scope.

### Local runtime and data persistence

The Windows launcher stores the database, XML uploads, logs, and generated secret in the user's local application-data folder under PortScope. It binds the application to 127.0.0.1 and opens the local dashboard in the browser. Runtime data is kept out of Git.

### Testing and version control

Automated tests cover XML validation, database path isolation, parsing, tag identity, comparisons, local launcher configuration, and an HTTP import workflow. The CI workflow runs on Ubuntu and Windows with Python 3.12 compatibility coverage.

## Current limitations

- Comparison results describe differences between imported XML snapshots only; a missing host does not prove that a device is offline.
- The risk indicator is an educational heuristic, not CVSS and not a vulnerability finding.
- There is no authentication or multi-user permission model. The intended use is a local, single-user tool.
- Results depend on the contents and scope of each imported XML snapshot.

## Further work

Future changes should remain focused on making the existing XML-review workflow clearer, easier to verify, and simpler to maintain rather than turning PortScope into a large network-management platform.

The HTTP upload route is intentionally kept thin. It validates the presence of the uploaded file, calls the Nmap import service, and translates service outcomes into user-facing messages. The import service owns XML validation, duplicate-content checking, safe file naming, file persistence, parser-process execution, cleanup after failures, and upload-history registration. The existing parser remains a separate process during this refactor so parser failures cannot leave a database connection open inside the Flask web process.

## Engineering decisions and lessons

### XML parsing and validation

Nmap XML is structured data with nested hosts, addresses, ports, service details, and optional script output. The import pipeline validates the uploaded file before parsing it, rejects malformed or unsupported XML, enforces a 10 MB limit, rejects entity declarations, and avoids importing identical XML content twice.

### Data storage

SQLite stores scan sessions, parsed result rows, upload history, and local/global tag records. Explicit database paths make it possible to isolate tests and keep normal user data outside the source directory.

### Data identity and comparison

A device is not identified by IP alone. Where MAC data is available, tag matching considers the IP/MAC identity and normalizes common MAC formatting differences. Port comparison also includes protocol, so the same numeric port under TCP and UDP is treated as two separate records.

### Heuristic risk indicator

The displayed score is a small, documented project heuristic. It is not CVSS, does not establish that a vulnerability exists, and only assigns non-zero scores to open-port rows. The formula and configured weights are documented in [Risk Methodology](docs/RISK_METHODOLOGY.md).

### Interface organization

The shared layout provides a small top navigation for Dashboard, Compare, and Tags. The dashboard keeps XML import, summary counts, and saved sessions together. Scan details group records by device identity and reveal technical metadata only when requested. Comparison pages show the differences first and keep field-level information in a separate detail view. The tag inventory keeps saved entries and the add-entry form distinct. The log page presents the imported scan's original output in a readable text view.

The interface uses the existing Bootstrap and Jinja stack. Styling is intentionally restrained: a light background, a compact navigation bar, consistent forms and tables, and a small set of status colors. No charting or front-end framework is required for the current scope.

### Local runtime and data persistence

The Windows launcher stores the database, XML uploads, logs, and generated secret in the user's local application-data folder under PortScope. It binds the application to 127.0.0.1 and opens the local dashboard in the browser. Runtime data is kept out of Git.

### Testing and version control

Automated tests cover XML validation, database path isolation, parsing, tag identity, comparisons, local launcher configuration, and an HTTP import workflow. The CI workflow runs on Ubuntu and Windows with Python 3.12 compatibility coverage.

## Current limitations

- Comparison results describe differences between imported XML snapshots only; a missing host does not prove that a device is offline.
- The risk indicator is an educational heuristic, not CVSS and not a vulnerability finding.
- There is no authentication or multi-user permission model. The intended use is a local, single-user tool.
- Results depend on the contents and scope of each imported XML snapshot.

## Further work

Future changes should remain focused on making the existing XML-review workflow clearer, easier to verify, and simpler to maintain rather than turning PortScope into a large network-management platform.
