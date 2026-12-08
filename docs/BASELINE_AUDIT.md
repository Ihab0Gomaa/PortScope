# PortScope — Baseline Audit

**Audit date:** 2026-12-08  
**Branch:** `audit/baseline-review`  
**Upstream project:** [yairemartinez/nmap_dashboard](https://github.com/yairemartinez/nmap_dashboard)  
**Upstream license:** MIT — the original `LICENSE` file is retained in this fork.

## 1. Purpose of this audit

This document records a static review of the fork before functional changes begin. It separates confirmed observations from items that still require local execution. It is not a claim that the application has been installed, launched, or penetration-tested.

## 2. What the inherited application already contains

The upstream codebase provides a useful starting point for PortScope:

- Flask application with route modules and Jinja templates.
- SQLite persistence for scan sessions, hosts, ports, and tagging data.
- Nmap XML import and parsing.
- Scan history and scan-to-scan comparison.
- Host/service tagging and heuristic risk scoring.
- PDF export and supporting archive/log scripts.
- Docker and Gunicorn deployment files.

Relevant implementation areas:

| Capability | Main files |
|---|---|
| App factory and configuration | `app/__init__.py`, `app/config.py` |
| Scan execution | `app/routes/run_scan.py`, `app/utils/scanner_presets.py` |
| XML import | `app/routes/core.py`, `app/utils/parse2_nmap.py` |
| Persistence and comparison | `app/utils/db_utils.py`, `app/routes/compare.py` |
| Risk heuristics | `app/utils/risk_utils.py` |
| Scan views and PDF output | `app/routes/scans.py`, `app/templates/` |

## 3. Findings confirmed by source inspection

### P0 — Scan target is hard-coded

In `app/routes/run_scan.py`, the request handler assigns the scan target to the literal `10.0.0.0/24`. The target is not currently selected by the user from the form. This prevents the project from behaving as a configurable network assessment tool and may scan an unintended range in a different environment.

**Decision:** Do not use the direct-scan action until the target handling is reviewed and constrained to an explicitly authorized target. The first safe path for the project is importing an existing Nmap XML result.

### P1 — Deployment grants broad network capabilities

The Compose configuration uses host networking and grants `NET_RAW` and `NET_ADMIN` capabilities. The upstream README also warns against exposing the service publicly and describes running the container with elevated privileges.

**Decision:** Treat the current Compose setup as a lab-only configuration. Do not expose it to the public internet. Revisit least-privilege deployment separately.

### P1 — Local development enables Flask debug mode

`run.py` starts Flask bound to loopback, but with `debug=True`. This is a development setting, not a production configuration. Keep it local and do not expose the debug server to other machines.

### P1 — Secrets are required at application import time

`app/config.py` raises a `RuntimeError` if `SECRET_KEY` is absent. The repository supplies `.env.example`, but a local `.env` file must be created before importing the application.

**Decision:** Keep real secrets out of Git; use a local environment file only.

### P2 — Dependencies and build are not fully reproducible

Python dependencies are pinned in `requirements.txt`, but the Dockerfile clones the Nmap repository without pinning a release or commit. A later rebuild may therefore install a different Nmap revision.

### P2 — Branding and documentation still describe the upstream project

The inherited README, page title/navigation, Docker container names, and maintainer label still contain upstream naming or setup assumptions. These must be changed deliberately as PortScope is customized, while retaining attribution and the MIT license.

### P2 — Automated tests are not apparent in the repository tree

The initial repository tree contains no obvious `tests/` directory or CI workflow. This does not prove that the code has never been tested; it means there is no visible automated test baseline in the files reviewed.

## 4. Repository hygiene checked

- The MIT license is present and retained.
- `.env.example` is present and `.env` is ignored by Git.
- The tracked database placeholder and tracked log placeholders reviewed in the Git tree are zero-byte files; no populated scan database or log content was found in those entries.
- The scan import directory currently contains only its placeholder file.

## 5. Current limitations

The audit was performed by reading the GitHub repository tree and source files. The application has **not yet been launched locally** on Windows 11 or Kali Linux. Dependency installation, database initialization, route behavior, XML import, comparison correctness, and PDF generation remain to be verified at runtime.

## 6. Recommended work order

1. Establish a repeatable local startup and capture any installation/runtime failures.
2. Validate XML import with a small, known-good Nmap XML fixture.
3. Validate scan history and comparison against two controlled XML fixtures.
4. Replace the hard-coded scan target with an explicit, validated, authorization-scoped input before enabling direct scans.
5. Add PortScope-specific exposure explanations, visual comparison, and report presentation.
6. Update branding and user-facing documentation after the core flow is stable.

## 7. Project provenance

PortScope is being developed as a customized derivative of `yairemartinez/nmap_dashboard`. The upstream MIT license and copyright notice are retained. New work will be documented through commits, and the application documentation will distinguish inherited components from PortScope-specific changes.

---

**Status:** Baseline source audit recorded. Runtime verification is the next work item; no application behavior has been modified in this task.
