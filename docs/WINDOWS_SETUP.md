# Windows setup and local verification

This guide covers the PortScope workflow: importing an Nmap XML file, reviewing scan details, comparing two scan sessions, and adding basic tags. The application does not execute Nmap scans.

## Recommended daily launch

After installing the dependencies below, double-click `Start-PortScope.bat` in the repository folder. The launcher opens the dashboard and stores the local database, imported XML files, logs, and stable secret under `%LOCALAPPDATA%\\PortScope`. This location is separate from the source code and persists across restarts.

You can use the same launcher from PowerShell:

```powershell
& .\\.venv\\Scripts\\python.exe run_local.py
```

Stop the application with Ctrl+C in the launcher's console window. It listens only on `127.0.0.1`.

## 1. Create a Python environment

Open PowerShell in the repository folder:

```powershell
python --version
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Use Python 3.12 for the same version covered by the Windows CI job.

## 2. Configure temporary local data

Use a separate directory for the verification database, uploads, and logs:

```powershell
$workRoot = Join-Path $env:TEMP ("portscope-check-" + [guid]::NewGuid().ToString("N"))
$dataRoot = Join-Path $workRoot "data"
$uploadRoot = Join-Path $workRoot "uploads"
$logRoot = Join-Path $workRoot "logs"
New-Item -ItemType Directory -Force -Path $dataRoot, $uploadRoot, $logRoot | Out-Null

$env:SECRET_KEY = (& .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
$env:PORTSCOPE_DATABASE_PATH = Join-Path $dataRoot "portscope.db"
$env:PORTSCOPE_UPLOAD_FOLDER = $uploadRoot
$env:PORTSCOPE_LOG_DIR = $logRoot
$env:FLASK_DEBUG = "0"
$env:PORTSCOPE_PORT = "5050"
```

The generated secret is temporary and stays in this PowerShell session. Do not commit it.

## 3. Run the automated tests

```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { throw "PortScope tests failed." }
```

The integration test starts the Flask application on loopback, uploads a synthetic XML fixture, checks the dashboard and scan-detail page, and confirms that the removed live-scan, PDF, network-registry, and undo routes are unavailable.

## 4. Start the dashboard

```powershell
& .\.venv\Scripts\python.exe run.py
```

Open http://127.0.0.1:5050 in your browser. The development server binds to 127.0.0.1. Stop it with Ctrl+C.

For an import check, click **Download sample Nmap XML** in the dashboard, then select the downloaded `portscope-sample.xml` file in the **Import Scan (XML)** form. The sample contains synthetic documentation-only addresses and does not contact a network. The same sample is stored at `app/static/sample_nmap.xml` for automated tests.

The risk indicator is a small project heuristic rather than a vulnerability verdict. See [Risk methodology](RISK_METHODOLOGY.md) for the weights and thresholds.

## 5. Remove temporary verification data

After stopping the server:

```powershell
Remove-Item -LiteralPath $workRoot -Recurse -Force
```

The temporary environment variables and secret disappear when the PowerShell session is closed.
