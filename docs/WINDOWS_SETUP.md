# Windows 11 setup and verification

This guide runs PortScope locally on Windows 11 for reviewing **imported Nmap XML files**. It does not run Nmap or perform live network scans. Live scanning remains disabled.

## 1. Create the Python environment

Open PowerShell in the PortScope repository folder. The commands below target Python 3.12, which is covered by the Windows CI job.

```powershell
py -3.12 --version
py -3.12 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If `py -3.12` is not available, use the Python launcher version installed on the machine and keep the same version for the virtual environment and all later commands.

## 2. Use an isolated temporary data directory

These settings keep test data, uploads, and logs outside the repository, so the tracked `nmap_results.db` and project files are not used by this verification run.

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
$env:PORTSCOPE_LIVE_SCANNING = "false"
$env:PORTSCOPE_AUTHORIZED_CIDRS = ""
$env:FLASK_DEBUG = "0"
$env:PORTSCOPE_PORT = "5050"
```

The generated `SECRET_KEY` exists only in this PowerShell session. Do not commit it or send it to anyone.

## 3. Run the automated checks

```powershell
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { throw "PortScope tests failed." }
```

The integration test starts the Flask app on loopback, uploads a synthetic XML fixture, checks the dashboard and scan-detail responses, and confirms that the live-scan endpoint remains blocked by default.

## 4. Start the local dashboard

```powershell
& .\.venv\Scripts\python.exe run.py
```

Open [http://127.0.0.1:5050](http://127.0.0.1:5050) in your browser. The development server binds to `127.0.0.1`, not to all network interfaces. Stop it with `Ctrl+C`.

For a visual import check, use the repository fixture `tests/fixtures/sample_nmap.xml` in the **Import Scan (XML)** form. It contains documentation-only sample data; no live scan is needed.

## 5. PDF export on Windows (optional)

The dashboard and XML-import workflow do not require the WeasyPrint native runtime. PDF export does: WeasyPrint 65.1 depends on Pango and its native libraries. When those libraries cannot be loaded, PortScope now returns a clear HTTP 503 response for the PDF export route instead of failing during application startup.

To enable PDF export, follow the [official WeasyPrint 65.1 Windows installation instructions](https://doc.courtbouillon.org/weasyprint/v65.1/first_steps.html#windows). Those instructions use MSYS2 to install Pango. If the DLL directory is not discoverable automatically, follow the same documentation's `WEASYPRINT_DLL_DIRECTORIES` guidance and point it at the directory that actually contains the required DLL files.

## 6. Remove the temporary verification data

After stopping the server, run:

```powershell
Remove-Item -LiteralPath $workRoot -Recurse -Force
```

The environment variables and temporary secret disappear when the PowerShell session is closed.
