# Application startup and XML import integration test

The integration test starts the Flask application on an ephemeral loopback port, with its process working directory outside the repository. It then:

1. Requests the dashboard and checks that XML import is available.
2. Confirms that live scanning, PDF export, the separate device registry, and scan restoration routes are not registered.
3. Uploads a synthetic Nmap XML fixture using a multipart HTTP request.
4. Opens the imported scan-detail page and checks that the expected host and service appear.
5. Verifies the database session, result rows, upload record, tags, XML file, and configured data paths.

The fixture uses documentation-only IP addresses. The test does not invoke Nmap or contact external hosts.

The optional `PORTSCOPE_DATABASE_PATH`, `PORTSCOPE_UPLOAD_FOLDER`, and `PORTSCOPE_LOG_DIR` settings allow tests to use temporary directories. Leave them blank in a normal local run to use the project defaults.
