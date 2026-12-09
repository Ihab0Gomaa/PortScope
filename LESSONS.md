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

The dashboard, scan review, comparison, tag inventory, and log viewer share one layout and navigation. The tag inventory separates saved labels from the add-entry form so that reading, editing, and adding records are distinct tasks.

### Local runtime and data persistence

The Windows launcher stores the database, XML uploads, logs, and generated secret in the user's local application-data folder under PortScope. It binds the application to 127.0.0.1 and opens the local dashboard in the browser. Runtime data is kept out of Git.

### Testing and version control

Automated tests cover XML validation, database path isolation, parsing, tag identity, comparisons, local launcher configuration, and an HTTP import workflow. The CI workflow runs on Ubuntu and Windows with Python 3.12 compatibility coverage.

## Current limitations

- Scan details still use a wide results table; a compact summary with expandable technical details remains a useful future UI improvement.
- There is no authentication or multi-user permission model. The intended use is a local, single-user tool.
- Results depend on the contents and scope of the imported XML snapshot. Missing hosts or ports are not definitive proof that a device is offline.
- Risk scores are educational indicators, not a security verdict.

## Further work

Future changes should remain focused on making the existing XML-review workflow clearer, easier to verify, and simpler to maintain rather than turning PortScope into a large network-management platform.
