# Application architecture

## Application flow

PortScope is a local Flask application. Its normal Windows entry point is `Start-PortScope.bat`, which starts `run_local.py`.

The launcher:
- creates the per-user data directories under `%LOCALAPPDATA%\PortScope`;
- creates or reuses the local secret;
- configures the SQLite database, XML upload, and log paths;
- disables Flask debug mode;
- binds the server to `127.0.0.1` and opens the browser after startup.

The application does not scan networks or connect to imported hosts. Its input is an Nmap XML file selected by the user.

## Request and presentation layers

Flask blueprints in `app/routes/` handle page requests, form data, redirects, and user-facing messages. The shared Jinja layout lives in `app/templates/layout.html`; navigation, notifications, footer, and import controls are isolated in reusable partials.

All screens use one local stylesheet, `app/static/css/portscope-interface.css`, and the small local script, `app/static/js/portscope.js`. The interface does not need a remote CDN, font service, front-end framework, or icon package at runtime.

## XML import boundary

`app/services/scan_import.py` owns the import workflow:

1. Check the uploaded file and extension.
2. Enforce the size and XML safety rules.
3. Validate the Nmap XML structure.
4. Detect duplicate content.
5. Enforce a bounded HTTP request size before Flask accepts an oversized upload, then validate the XML file's own 10 MB limit.
6. Store the XML under a safe generated filename.
6. Run `app/utils/parse2_nmap.py` as a separate process.
7. Validate the returned session ID and clean up on failure.
8. Register the successful upload in SQLite.

The parser prefers Nmap's `<scaninfo>` metadata for the scan type, retains the legacy filename fallback for older or synthetic XML, and preserves IPv6 addresses when a host has no IPv4 address. Device counts use the same IP plus normalized-MAC identity as the scan-detail view.

The parser remains a separate process so parser failures do not leave a database connection open inside the Flask request process.

## Data and repository layer

SQLite stores the imported sessions, parsed scan results, upload history, and device/service tags. The database and uploaded files are kept outside the source tree during normal Windows use.

- `scan_repository.py` owns saved-session and scan-result queries.
- `comparison_repository.py` compares hosts and ports across two saved sessions. Port identity includes both protocol and port number. When the same IP has different non-empty MAC sets in the two snapshots, PortScope withholds the port comparison and lists the identity for review. If MAC data is missing on either side, it falls back to IP matching. A device that moves to a different IP is currently listed as missing/new rather than matched across addresses.
- `tag_repository.py` owns global and session-scoped device/service labels. Global identity uses IP and normalized MAC when available.
- `db_utils.py` initializes the schema and retains compatibility helpers for the parser and routes.

A workspace reset is an explicit, confirmed action. It clears the workspace's database records but does not remove the local database file, generated secret, or original XML/log files.

## Security and limitations

- The server binds to loopback (`127.0.0.1`) and debug mode is disabled by the normal launcher.
- XML upload validation rejects malformed or unsupported input and limits files to 10 MB.
- Response headers include a restrictive Content Security Policy and standard browser security headers.
- PortScope has no authentication or multi-user role system; it is intended as a local, single-user application.
- Findings and risk values are limited observations from imported scan data. They are not vulnerability verdicts, proof of compromise, or a replacement for a security assessment.

## Verification

Run:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests use temporary SQLite databases, synthetic XML fixtures, and a local loopback HTTP server. The HTTP smoke flow covers the fresh workspace, XML import, scan review, comparison, tags, logs, and explicit workspace reset. CI runs on Linux and Windows.
