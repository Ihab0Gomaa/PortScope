# Application startup and XML import integration test

The smoke test starts the real Flask development server on an ephemeral loopback port, with its process working directory outside the repository. It then:

1. Requests the dashboard over HTTP and checks that XML import is available.
2. Confirms the direct-scan route is disabled in the default configuration.
3. Uploads a synthetic Nmap XML fixture over HTTP multipart form data.
4. Follows the scan-detail route and checks that the imported host and service are rendered.
5. Verifies the database session, result rows, upload record, tags, XML file, and configured data paths.

The fixture uses documentation-only IP addresses and is never scanned. The test does not invoke Nmap or access external hosts.

The optional `PORTSCOPE_DATABASE_PATH`, `PORTSCOPE_UPLOAD_FOLDER`, and `PORTSCOPE_LOG_DIR` settings allow an isolated instance to store generated data in a temporary directory. Leave them blank in a normal installation to keep the defaults under the project directory.
