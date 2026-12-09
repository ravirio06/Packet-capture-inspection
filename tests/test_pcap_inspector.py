"""Unit tests for HTTP and DNS packet capture parsing."""

import pathlib
import unittest

from pcap_inspector import filter_packets, inspect_pcap

PCAP_FILE = pathlib.Path(__file__).resolve().parent.parent / "capture" / "synthetic_http_dns.pcap"


class TestPcapInspector(unittest.TestCase):
    """Verify http and dns display filters extract expected fields cleanly."""

    def test_http_filter_identifies_method_and_path(self) -> None:
        packets = inspect_pcap(PCAP_FILE)
        http_pkts = filter_packets(packets, "http")

        self.assertEqual(len(http_pkts), 2)
        req = http_pkts[0]
        self.assertEqual(req.http_method, "GET")
        self.assertEqual(req.http_path, "/modules/everyday-security")
        self.assertEqual(req.http_host, "training.lab.example")

    def test_dns_filter_identifies_training_name(self) -> None:
        packets = inspect_pcap(PCAP_FILE)
        dns_pkts = filter_packets(packets, "dns")

        self.assertEqual(len(dns_pkts), 2)
        self.assertEqual(dns_pkts[0].dns_query_name, "training.lab.example")


if __name__ == "__main__":
    unittest.main()
