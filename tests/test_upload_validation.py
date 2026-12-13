import io
import os
import sqlite3
import subprocess
from types import SimpleNamespace
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("SECRET_KEY", "portscope-test-only-secret")

from flask import Flask
from app.routes import core, scans
from app.services.scan_import import MAX_XML_UPLOAD_BYTES, MAX_UPLOAD_REQUEST_BYTES


class UploadValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.upload_folder = Path(self.temp_dir.name) / "uploads"
        self.original_upload_folder = core.UPLOAD_FOLDER
        self.original_db_path = core.DB_PATH
        self.database_path = Path(self.temp_dir.name) / "history.db"
        core.UPLOAD_FOLDER = str(self.upload_folder)
        core.DB_PATH = str(self.database_path)
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute("CREATE TABLE scan_sessions (id INTEGER PRIMARY KEY, xml_path TEXT)")

        app = Flask(__name__)
        app.config["SECRET_KEY"] = "portscope-test-only-secret"
        app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_REQUEST_BYTES
        app.register_blueprint(core.bp)
        app.register_blueprint(scans.bp)
        self.client = app.test_client()

    def tearDown(self):
        core.UPLOAD_FOLDER = self.original_upload_folder
        core.DB_PATH = self.original_db_path
        self.temp_dir.cleanup()

    def post_file(self, filename, payload):
        return self.client.post(
            "/upload",
            data={"xmlfile": (io.BytesIO(payload), filename)},
            content_type="multipart/form-data",
        )

    def assert_rejected_without_parser(self, filename, payload, expected_message):
        with patch("app.services.scan_import.subprocess.run") as parser:
            response = self.post_file(filename, payload)

        self.assertEqual(302, response.status_code)
        parser.assert_not_called()
        with self.client.session_transaction() as session:
            messages = [message for _category, message in session.get("_flashes", [])]
        self.assertTrue(any(expected_message in message for message in messages), messages)
        self.assertFalse(self.upload_folder.exists() and any(self.upload_folder.iterdir()))

    def test_missing_file_is_rejected(self):
        response = self.client.post("/upload", data={}, follow_redirects=False)
        self.assertEqual(302, response.status_code)
        with self.client.session_transaction() as session:
            self.assertTrue(session.get("_flashes"))

    def test_non_xml_extension_is_rejected(self):
        self.assert_rejected_without_parser("notes.txt", b"<nmaprun/>", "extension")

    def test_empty_xml_file_is_rejected(self):
        self.assert_rejected_without_parser("empty.xml", b"", "empty")

    def test_malformed_xml_is_rejected(self):
        self.assert_rejected_without_parser("broken.xml", b"<nmaprun><host>", "not well-formed")

    def test_valid_xml_with_non_nmap_root_is_rejected(self):
        self.assert_rejected_without_parser("other.xml", b"<root><host /></root>", "not an Nmap")

    def test_oversized_xml_is_rejected(self):
        payload = b"<nmaprun>" + (b" " * MAX_XML_UPLOAD_BYTES) + b"</nmaprun>"
        self.assert_rejected_without_parser("large.xml", payload, "too large")

    def test_oversized_http_request_is_rejected_before_import_processing(self):
        payload = b"x" * MAX_UPLOAD_REQUEST_BYTES

        with patch("app.services.scan_import.subprocess.run") as parser:
            response = self.post_file("too-large.xml", payload)

        self.assertEqual(302, response.status_code)
        parser.assert_not_called()
        self.assertFalse(self.upload_folder.exists() and any(self.upload_folder.iterdir()))
        with self.client.session_transaction() as session:
            messages = [message for _category, message in session.get("_flashes", [])]
        self.assertTrue(
            any("request is too large" in message and "10 MB" in message for message in messages),
            messages,
        )

    def test_identical_xml_is_not_imported_twice(self):
        self.upload_folder.mkdir(parents=True, exist_ok=True)
        previous_file = self.upload_folder / "previous.xml"
        payload = b'<?xml version="1.0"?><nmaprun><host /></nmaprun>'
        previous_file.write_bytes(payload)
        with closing(sqlite3.connect(self.database_path)) as conn, conn:
            conn.execute(
                "INSERT INTO scan_sessions (xml_path) VALUES (?)",
                (str(previous_file),),
            )

        with patch("app.services.scan_import.subprocess.run") as parser:
            response = self.post_file("copy.xml", payload)

        self.assertEqual(302, response.status_code)
        parser.assert_not_called()
        self.assertEqual([previous_file], list(self.upload_folder.iterdir()))
        with self.client.session_transaction() as session:
            messages = [message for _category, message in session.get("_flashes", [])]
        self.assertTrue(any("already been imported" in message for message in messages))

    def test_entity_declarations_are_rejected(self):
        payload = b'<!DOCTYPE nmaprun [<!ENTITY test "value">]><nmaprun>&test;</nmaprun>'
        self.assert_rejected_without_parser("entities.xml", payload, "entity declarations")

    def test_parser_failure_removes_saved_xml_and_shows_error(self):
        payload = b'<?xml version="1.0"?><nmaprun><host /></nmaprun>'
        failure = subprocess.CalledProcessError(
            1, ["parse2_nmap.py"], stderr="synthetic parser failure"
        )
        with patch("app.services.scan_import.subprocess.run", side_effect=failure):
            response = self.post_file("valid.xml", payload)

        self.assertEqual(302, response.status_code)
        self.assertEqual([], list(self.upload_folder.iterdir()))
        with self.client.session_transaction() as session:
            messages = [message for _category, message in session.get("_flashes", [])]
        self.assertTrue(any("Import failed" in message for message in messages), messages)

    def test_parser_without_session_id_removes_saved_xml(self):
        payload = b'<?xml version="1.0"?><nmaprun><host /></nmaprun>'
        parser_result = SimpleNamespace(stdout="no session id\n", stderr="")
        with patch("app.services.scan_import.subprocess.run", return_value=parser_result):
            response = self.post_file("valid.xml", payload)

        self.assertEqual(302, response.status_code)
        self.assertEqual([], list(self.upload_folder.iterdir()))
        with self.client.session_transaction() as session:
            messages = [message for _category, message in session.get("_flashes", [])]
        self.assertTrue(any("No scan session was created" in message for message in messages), messages)

    def test_upload_history_failure_keeps_imported_session_and_redirects_to_it(self):
        payload = b'<?xml version="1.0"?><nmaprun><host /></nmaprun>'
        parser_result = SimpleNamespace(stdout="42\n", stderr="")
        with patch("app.services.scan_import.subprocess.run", return_value=parser_result):
            response = self.post_file("valid.xml", payload)

        self.assertEqual(302, response.status_code)
        self.assertTrue(response.headers["Location"].endswith("/scan/42"))
        self.assertEqual(1, len(list(self.upload_folder.glob("*.xml"))))
        with self.client.session_transaction() as session:
            messages = [message for _category, message in session.get("_flashes", [])]
        self.assertTrue(any("upload history could not be saved" in message for message in messages), messages)


if __name__ == "__main__":
    unittest.main()
