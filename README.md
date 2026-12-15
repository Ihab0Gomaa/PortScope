# PortScope

PortScope is a small, local application for reviewing **existing Nmap XML scan results**. It imports XML snapshots, stores them in SQLite, and provides a clear workspace for reviewing hosts, ports, services, comparing saved sessions, and organizing devices with tags.

PortScope does **not** run Nmap or perform live network scans.

## Start PortScope

### First-time setup

Install Python 3.12, then open PowerShell in the project folder and run:

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Everyday use

Double-click **Start-PortScope.bat**. Your browser opens the local workspace at:

```text
http://127.0.0.1:5050
```

Keep the console window open while using PortScope. Press **Ctrl+C** in that window to stop the application.

The launcher stores the SQLite database, uploaded XML files, logs, and generated secret under:

```text
%LOCALAPPDATA%\PortScope
```

This location is separate from the project folder and persists between application starts. PortScope binds only to `127.0.0.1`.

## First run and workspace data

A new installation opens with an empty workspace. No scans or sample data are imported automatically.

1. Choose an Nmap XML file exported on your computer.
2. Import it into PortScope.
3. Open the saved session to review its results.

The sample XML is optional. It contains synthetic documentation-only addresses and is available from the workspace when you want to try the import flow.

Saved sessions remain available when PortScope is closed and reopened. Use **Delete** beside a session to remove that session's database records. On the first launch after the workspace refresh, PortScope removes only a previously imported copy of the bundled optional sample XML; real scan imports and original files are kept.

To return the entire workspace to its first-run state, open **Workspace options → Clear workspace data** and confirm. This clears saved sessions, scan results, upload-history records, and device/service tags. The original XML and log files, local settings, and generated secret are retained.

## Main features

- Import and validate Nmap XML files (10 MB maximum); reject malformed or unsupported files and skip duplicate XML content.
- Review hosts, ports, services, operating-system details, scripts, tags, and scan metadata.
- Compare two saved sessions and inspect recorded host, port, and service changes.
- Maintain reusable device and service tags.

The simplified interface focuses on imported hosts, ports, services, tags, and session comparison. The repository retains documented risk-scoring and rule-based review logic for learning and regression testing, but these are not presented as conclusions in the main review screens. The risk calculation is not CVSS and does not prove that a vulnerability exists.

## Project structure

| Path | Purpose |
|---|---|
| `app/routes/` | Flask pages and request handling |
| `app/services/` | XML import workflow |
| `app/repositories/` | SQLite persistence for scans, comparisons, and tags |
| `app/utils/` | Nmap parser, database helpers, and review logic |
| `app/templates/` | Jinja pages and shared components |
| `app/static/` | Local CSS, JavaScript, icons, and optional sample XML |
| `docs/` | Architecture, Windows setup, and feature methodology |
| `tests/` | Unit, integration, and Windows compatibility tests |
| `Start-PortScope.bat` | One-click Windows launcher |

## Run the tests

With the project virtual environment:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests use temporary databases and synthetic XML fixtures. They do not run Nmap or contact external hosts.

## Technology

- Python 3.12 / Flask
- SQLite
- Jinja templates
- Local CSS and JavaScript
- Nmap XML input

## Project origin and license

PortScope is an individual adaptation of [Nmap Dashboard by Yair Martinez](https://github.com/yairemartinez/nmap_dashboard). It began as a fork. The upstream MIT license and copyright attribution are retained in [LICENSE](LICENSE).

## Further documentation

- [Application architecture](docs/ARCHITECTURE.md)
- [Windows setup and verification](docs/WINDOWS_SETUP.md)
- [Risk indicator methodology](docs/RISK_METHODOLOGY.md)
- [Security review rules and limitations](docs/SECURITY_REVIEW.md)
- [Common-port service reference](docs/SERVICE_REFERENCE.md)
