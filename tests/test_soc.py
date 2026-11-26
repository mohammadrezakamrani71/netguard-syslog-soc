"""Unit tests for NetGuardSyslogSOC."""

import unittest

from netguard_soc.analyzer import analyze_logs
from netguard_soc.reporter import render_html_report, render_json_report, render_markdown_report


class TestSocAnalyzer(unittest.TestCase):
    def test_detects_ssh_bruteforce_and_ospf_drop(self) -> None:
        sample = "\n".join(
            [
                "Failed password for admin from 198.51.100.10 port 1111 ssh2",
                "Failed password for admin from 198.51.100.10 port 1112 ssh2",
                "Failed password for admin from 198.51.100.10 port 1113 ssh2",
                "%OSPF-5-ADJCHG: Process 1, Nbr 10.0.0.2 on Gi0/0 from FULL to DOWN",
            ]
        )
        res = analyze_logs(sample, ssh_threshold=3)
        categories = {i.category for i in res.incidents}
        self.assertIn("SSH Brute-Force", categories)
        self.assertIn("Routing Adjacency Drop", categories)

    def test_detects_acl_and_interface_flaps(self) -> None:
        sample = "\n".join(
            [
                "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
                "%LINK-3-UPDOWN: Interface Gi0/1, changed state to up",
                "%SEC-6-IPACCESSLOGP: list ISOLATE denied tcp 10.20.20.5(1234) -> 10.20.10.5(445)",
                "%SEC-6-IPACCESSLOGP: list ISOLATE denied tcp 10.20.20.5(1235) -> 10.20.10.5(3389)",
            ]
        )
        res = analyze_logs(sample, flap_threshold=2)
        categories = {i.category for i in res.incidents}
        self.assertIn("Interface Flapping", categories)
        self.assertIn("ACL Lateral/Blocked Traffic", categories)

    def test_reports_render(self) -> None:
        res = analyze_logs("Failed password for root from 192.0.2.1 port 22 ssh2\n" * 3)
        self.assertIn("NetGuard Mini-SOC Incident Report", render_markdown_report(res, "test.log"))
        self.assertIn("<!DOCTYPE html>", render_html_report(res, "test.log"))
        self.assertIn("SSH Brute-Force", render_json_report(res))


if __name__ == "__main__":
    unittest.main()
