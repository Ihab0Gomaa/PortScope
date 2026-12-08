# PortScope

PortScope is a small Flask application for reviewing Nmap scan results imported from XML files. It stores scan sessions in SQLite and provides a dashboard for inspecting hosts, ports, services, comparing two scan sessions, and adding basic device or service tags.

## Main functions

- Import an Nmap XML file and save its results as a scan session.
- Review host, port, service, operating-system, and basic heuristic risk information.
- Download a synthetic sample XML file to try the import workflow without scanning a network.
- Validate XML uploads, reject unsupported files, and skip duplicate scan files.
- Compare two imported sessions to identify added, removed, or changed hosts and ports.
- Add or update simple device and service tags.

PortScope reviews existing scan output. It does not run Nmap, perform live network scans, manage a separate device registry, or generate PDF reports.

## Technology

- Python and Flask
- SQLite
- Jinja templates and Bootstrap
- Nmap XML input

## Run locally on Windows

Python 3.12 is covered by the Windows compatibility workflow.

```powershell
py -3.12 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate a private secret:

```powershell
& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Place the generated value in the local `.env` file as `SECRET_KEY=...`. Do not commit or share the real secret.

Start the application:

```powershell
& .\.venv\Scripts\python.exe run.py
```

Open http://127.0.0.1:5050.

For temporary database paths and the full verification procedure, see [Windows setup](docs/WINDOWS_SETUP.md).

## Tests

```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The automated tests use temporary SQLite databases, synthetic XML fixtures, and a local loopback HTTP server. They do not run Nmap or contact external hosts.

## Project origin and scope

PortScope is an individual adaptation of [Nmap Dashboard by Yair Martinez](https://github.com/yairemartinez/nmap_dashboard). It began as a fork; the upstream MIT license and copyright attribution are retained. The repository's history and pull requests record the changes made to the inherited application.

This project focuses on a limited academic workflow rather than a full network-management or commercial security platform. Risk values are simple heuristics for learning and review; they are not CVSS scores or a substitute for a security assessment. The scoring weights and thresholds are documented in [Risk methodology](docs/RISK_METHODOLOGY.md).
