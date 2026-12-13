"""Regression tests for evidence-based scan security findings."""

import unittest

from app.utils.security_review import build_security_findings


def scan_row(ip="192.0.2.10", protocol="tcp", port=23, state="open", service="telnet"):
    """Build the selected columns returned by get_scan_details."""
    return (
        ip, protocol, port, state, service,
        "", "", "", "", "", "", "", "", "", "", 0,
    )


class SecurityReviewTests(unittest.TestCase):
    def test_open_telnet_service_produces_one_review_finding(self):
        findings = build_security_findings([scan_row()])

        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("TELNET_OPEN", finding["rule_id"])
        self.assertEqual("review", finding["severity"])
        self.assertEqual("192.0.2.10", finding["host_ip"])
        self.assertEqual(23, finding["port"])
        self.assertIn("Nmap reported", finding["evidence"])
        self.assertIn("not proof", finding["limitation"])

    def test_closed_or_filtered_telnet_does_not_produce_a_finding(self):
        for state in ("closed", "filtered", "closed|filtered"):
            with self.subTest(state=state):
                self.assertEqual(
                    [],
                    build_security_findings([scan_row(state=state)]),
                )

    def test_open_port_23_without_a_telnet_service_label_is_not_assumed_to_be_telnet(self):
        self.assertEqual(
            [],
            build_security_findings([scan_row(service="")]),
        )

    def test_open_port_23_with_a_different_service_is_not_misclassified(self):
        self.assertEqual(
            [],
            build_security_findings([scan_row(service="ssh")]),
        )

    def test_non_telnet_open_services_are_not_flagged_by_this_rule(self):
        self.assertEqual(
            [],
            build_security_findings([scan_row(port=22, service="ssh")]),
        )

    def test_telnet_detected_on_a_nonstandard_tcp_port_is_still_reviewed(self):
        findings = build_security_findings([
            scan_row(port=2323, service="telnet"),
        ])

        self.assertEqual(1, len(findings))
        self.assertEqual(2323, findings[0]["port"])
        self.assertIn("2323/TCP", findings[0]["evidence"])

    def test_udp_telnet_label_is_not_matched_by_the_tcp_rule(self):
        self.assertEqual(
            [],
            build_security_findings([scan_row(protocol="udp")]),
        )

    def test_duplicate_rows_produce_a_single_finding(self):
        row = scan_row()
        self.assertEqual(1, len(build_security_findings([row, row])))

    def test_results_are_sorted_deterministically(self):
        findings = build_security_findings([
            scan_row(ip="192.0.2.20", port=2323),
            scan_row(ip="192.0.2.10", port=23),
        ])

        self.assertEqual(
            ["192.0.2.10", "192.0.2.20"],
            [item["host_ip"] for item in findings],
        )


if __name__ == "__main__":
    unittest.main()
