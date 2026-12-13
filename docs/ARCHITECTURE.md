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
