# Windows setup

This page covers installation, normal launch, local data storage, and project verification on Windows 11.

## Requirements

- Windows 10 or Windows 11
- Python 3.12
- Git (only if you are cloning or updating the repository)

## 1. Install dependencies

Open PowerShell in the PortScope project folder:

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## 2. Start the application

Double-click `Start-PortScope.bat`, or run:

```powershell
& .\.venv\Scripts\python.exe run_local.py
```

The browser opens at `http://127.0.0.1:5050`. Keep the console window open while using PortScope. Press Ctrl+C to stop the application.

## 3. Local data

The launcher keeps these files under `%LOCALAPPDATA%\PortScope`:

- `data\portscope.db` — saved sessions and parsed scan records.
- `uploads\` — original imported XML files.
- `logs\` — application and parser logs.
- `secret.key` — the local Flask signing secret.

These paths are separate from the source code. Saved sessions remain between application starts.

A fresh installation starts with an empty workspace. To clear an existing workspace, use **Workspace options → Clear workspace data** in the app and confirm. This removes saved records and tags from SQLite, but preserves the original XML/log files, local settings, and secret.

## 4. Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { throw "PortScope tests failed." }
```

Tests use isolated temporary paths and synthetic XML. They do not run Nmap or connect to external hosts.

## Notes

- PortScope reviews XML exported by Nmap; it does not execute Nmap.
- The local server listens only on `127.0.0.1`.
- Do not commit `.env`, generated secrets, databases, uploads, or logs.
- For the project scope and feature limitations, see the [README](../README.md).
