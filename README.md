# PortScope

PortScope is a small Flask application for reviewing Nmap scan results imported from XML files. It stores scan sessions in SQLite and provides a dashboard for inspecting hosts, ports, services, comparing two scan sessions, and adding basic device or service tags.

## Quick start

After the one-time setup below, everyday use is simple:

1. Open the project folder.
2. Double-click **Start-PortScope.bat**.
3. Your browser opens the local dashboard automatically.

Keep the small console window open while using PortScope. Press **Ctrl+C** in that window when you want to stop the application. Starting it again while it is already running opens the dashboard in another browser tab instead of launching a second server.

## Main screens

- **Dashboard** — import an Nmap XML file, view a few session totals, filter scan history, and open saved sessions.
- **Scan details** — review grouped devices, ports, services, available metadata, tags, and the project risk indicator.
- **Compare scans** — select two saved XML sessions and inspect recorded host and port changes.
- **Comparison detail** — review the earlier and later values for one port.
- **Tags** — search and maintain reusable device and service labels.
- **Scan log** — read the log associated with an imported session.

## Project layout

- **app/routes/** — thin Flask request and response handlers.
- **app/services/** — application workflows such as validating and importing Nmap XML.
- **app/repositories/** — focused persistence operations for scan sessions, scan results, and tags.
- **app/utils/** — parser, database queries, and focused domain helpers.
- **app/templates/** — page templates, shared partials, and reusable presentation macros.
- **app/static/css/portscope-interface.css** — the single local interface stylesheet and responsive design system.
- **app/static/js/portscope.js** — small local interactions for navigation-adjacent controls, import feedback, and tag search.
- **docs/** — setup instructions and the risk-scoring explanation.
- **tests/** — automated application and Windows compatibility tests.
- **Start-PortScope.bat** — normal one-click Windows launcher.
- **run_local.py** — local startup configuration used by the launcher.
- **run.py** — simple development runner.

## Main functions

- Import an Nmap XML file and save its results as a scan session.
- Review host, port, service, operating-system, and basic heuristic risk information.
- Review evidence-based service-exposure observations for supported rules; findings are not proof of vulnerabilities or attacks.
- Show textbook-aligned reference notes for six common ports, while keeping reference assignments separate from Nmap's detected service and the project risk indicator.
- Download a synthetic sample XML file to try the import workflow without scanning a network.
- Validate XML uploads, reject unsupported files, and skip duplicate scan files.
- Compare two imported sessions to identify added, removed, or changed hosts and ports.
- Add or update simple device and service tags.

PortScope reviews existing scan output. It does not run Nmap, perform live network scans, manage a separate device registry, or generate PDF reports.

## Technology

- Python and Flask
- SQLite
- Jinja templates with local CSS and lightweight JavaScript
- Nmap XML input

## Run locally on Windows

Python 3.12 is covered by the Windows compatibility workflow. From PowerShell in the repository folder, create the environment and install the dependencies:

    python --version
    python -m venv .venv
    .venv\Scripts\python.exe -m pip install --upgrade pip
    .venv\Scripts\python.exe -m pip install -r requirements.txt

A new installation starts with an empty workspace: no scan sessions or sample data are imported automatically. The sample XML is optional and can be imported manually from the dashboard. Imported sessions are intentionally kept in the local workspace between application starts. Use **Delete** beside one session to remove only that session's saved records. To return the entire app to its first-run state, open **Workspace options** and choose **Clear workspace data**. After confirmation, all sessions, scan results, upload-history rows, and device/service tags are removed from the local database. Original XML and log files remain on this computer; the application settings and generated secret are preserved.

For normal use, double-click **Start-PortScope.bat**. It starts the local application, opens the dashboard in your browser, and keeps the database, uploaded XML files, logs, and generated secret in the user's local application-data folder:

    %LOCALAPPDATA%\PortScope

The launcher binds only to 127.0.0.1. Stop it with Ctrl+C in its console window. The app can also be started from PowerShell with the local Python environment by running run_local.py.

For isolated temporary paths and the full verification procedure, see [Windows setup](docs/WINDOWS_SETUP.md).

## Tests

Run the automated tests from PowerShell with the project's virtual environment:

    .venv\Scripts\python.exe -m unittest discover -s tests -v

The automated tests use temporary SQLite databases, synthetic XML fixtures, and a local loopback HTTP server. They do not run Nmap or contact external hosts.

## Project origin and scope

PortScope is an individual adaptation of [Nmap Dashboard by Yair Martinez](https://github.com/yairemartinez/nmap_dashboard). It began as a fork; the upstream MIT license and copyright attribution are retained. The repository's history and pull requests record the changes made to the inherited application.

This project focuses on a limited academic workflow rather than a full network-management or commercial security platform. Risk values are simple heuristics for learning and review; they are not CVSS scores or a substitute for a security assessment. The scoring weights and thresholds are documented in [Risk methodology](docs/RISK_METHODOLOGY.md).
