"""Tests for the textbook-aligned common-port reference catalog."""

import unittest

from app.utils.service_reference import (
    get_service_reference,
    get_textbook_reference_ports,
)


class ServiceReferenceTests(unittest.TestCase):
    def test_catalog_contains_the_six_ports_named_in_case_project_3_1(self):
        self.assertEqual((20, 21, 23, 25, 53, 110), get_textbook_reference_ports())

    def test_known_tcp_ports_return_their_common_service_reference(self):
        expected = {
            20: "FTP data transfer",
            21: "FTP control",
            23: "Telnet remote login",
            25: "SMTP mail transfer",
            110: "POP3 mail retrieval",
        }
        for port, service_title in expected.items():
            with self.subTest(port=port):
                reference = get_service_reference(port, "tcp")
                self.assertIsNotNone(reference)
                self.assertEqual(service_title, reference["service_title"])

    def test_dns_reference_supports_both_tcp_and_udp(self):
        tcp_reference = get_service_reference(53, "tcp", "domain")
        udp_reference = get_service_reference(53, "udp", "dns")

        self.assertEqual("DNS name service", tcp_reference["service_title"])
        self.assertEqual("consistent", tcp_reference["detection_state"])
        self.assertEqual("consistent", udp_reference["detection_state"])

    def test_detected_service_is_reported_separately_from_port_reference(self):
        reference = get_service_reference(23, "tcp", "ssh")

        self.assertEqual("Telnet remote login", reference["service_title"])
        self.assertEqual("ssh", reference["detected_service"])
        self.assertEqual("different", reference["detection_state"])
        self.assertIn("cannot confirm or override", reference["detection_note"])

    def test_missing_service_label_is_not_treated_as_a_mismatch(self):
        reference = get_service_reference(25, "tcp", "")

        self.assertEqual("not_reported", reference["detection_state"])
        self.assertIn("did not provide", reference["detection_note"])

    def test_unknown_ports_and_unsupported_protocols_have_no_reference(self):
        self.assertIsNone(get_service_reference(22, "tcp", "ssh"))
        self.assertIsNone(get_service_reference(23, "udp", "telnet"))
        self.assertIsNone(get_service_reference(None, "tcp"))
        self.assertIsNone(get_service_reference("not-a-port", "tcp"))


if __name__ == "__main__":
    unittest.main()
