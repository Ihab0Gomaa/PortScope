# Repository layer

The repository layer contains focused database operations grouped by the data they own.

## Tag repository

`app/repositories/tag_repository.py` owns persistence for device and service tags:

- normalize MAC addresses for identity comparison;
- retrieve global tags by IP and normalized MAC;
- retrieve session-scoped tags by session ID and IP;
- insert, update, or clear tag values in both stores;
- preserve cursor injection so the Nmap parser can include tag writes in its active transaction.

`app/utils/db_utils.py` retains compatibility functions that pass the currently configured database path to this module. This allows the codebase and existing tests to migrate incrementally while preserving explicit database-path isolation.

## Data integrity

A global tag is not matched by IP alone when the session identifies a MAC address. A missing MAC only matches an IP-only global record; an ambiguous session identity is never guessed. Session tags remain scoped to the session ID and IP.
