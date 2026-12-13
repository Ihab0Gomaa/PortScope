# PortScope application architecture

## Request layer

Flask route modules handle HTTP concerns only: read request values, call an application service or database query, and select the response or template.

## Import service

`app/services/scan_import.py` owns the Nmap XML import workflow:

1. Check the uploaded filename and extension.
2. Validate XML structure, size, and entity-declaration policy.
3. Compare a SHA-256 digest with prior imported XML files to avoid duplicate imports.
4. Create a safe stored filename and persist the uploaded XML.
5. Run `app/utils/parse2_nmap.py` as a separate process.
6. Validate the parser's returned session ID and clean up files on failure.
7. Register the successful upload in SQLite.

The service does not render pages or flash messages. It raises typed exceptions so the Flask route can decide how to respond.

## Parser process boundary

The parser is still invoked in a separate Python process. This preserves the current database-import behavior while keeping parser crashes and unexpected exits outside the Flask request process. Replacing this boundary is a separate future refactor, not part of this task.

## Verification

- Upload validation tests exercise invalid extensions, empty/malformed/non-Nmap XML, oversized files, entity declarations, and duplicates.
- Additional service tests exercise parser failures, missing session IDs, file cleanup, and upload-history failures.
- The end-to-end HTTP smoke test exercises a successful XML import through the real Flask server using isolated temporary data paths.


## Presentation layer

The application uses one shared Jinja layout in `app/templates/layout.html`. Its header/navigation, flash notifications, and footer are isolated in `app/templates/partials/`; shared page-heading and summary-metric macros live in `_components.html`.

All user-facing screens use the same local interface stylesheet, `app/static/css/portscope-interface.css`, and the small local interaction script, `app/static/js/portscope.js`. The interface does not rely on a Bootstrap stylesheet, icon font, date-picker library, remote font, or CDN script. Responsive navigation, visible keyboard focus, and reduced-motion preferences are handled locally.

This presentation layer is intentionally separate from the Flask routes and repositories. Rebuilding the interface does not change how scan XML is validated, parsed, persisted, compared, or tagged.
