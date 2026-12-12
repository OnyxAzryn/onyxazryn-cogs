"""Tests for the pure host-list parsing helpers in ``linkguardian.utils``."""

from __future__ import annotations

import io
import unittest

from linkguardian.utils import read_hosts_file_domains, read_ip_file_ips


class ReadHostsFileDomainsTests(unittest.TestCase):
    def test_extracts_hosts_after_ip(self):
        f = io.StringIO("0.0.0.0 evil.example\n127.0.0.1 ads.evil.example tracker.evil.example\n")
        self.assertEqual(
            read_hosts_file_domains(f),
            ["evil.example", "ads.evil.example", "tracker.evil.example"],
        )

    def test_skips_comments_and_blank_lines(self):
        f = io.StringIO("# header\n\n   \n#0.0.0.0 commented.example\n0.0.0.0 real.example\n")
        self.assertEqual(read_hosts_file_domains(f), ["real.example"])

    def test_strips_inline_comments(self):
        f = io.StringIO("0.0.0.0 one.example # trailing note\ntwo.example\n")
        self.assertEqual(read_hosts_file_domains(f), ["one.example"])

    def test_ignores_lines_without_host(self):
        f = io.StringIO("127.0.0.1\nbare-token\n0.0.0.0 kept.example\n")
        self.assertEqual(read_hosts_file_domains(f), ["kept.example"])

    def test_empty_file(self):
        self.assertEqual(read_hosts_file_domains(io.StringIO("")), [])


class ReadIpFileIpsTests(unittest.TestCase):
    def test_extracts_bare_ips(self):
        f = io.StringIO("1.2.3.4\n5.6.7.8\n")
        self.assertEqual(read_ip_file_ips(f), (["1.2.3.4", "5.6.7.8"], 0))

    def test_skips_comments_and_blank_lines(self):
        f = io.StringIO("# header\n\n   \n# 9.9.9.9 commented\n10.0.0.1\n")
        self.assertEqual(read_ip_file_ips(f), (["10.0.0.1"], 0))

    def test_strips_inline_comments(self):
        f = io.StringIO("11.22.33.44 # trailing note\n")
        self.assertEqual(read_ip_file_ips(f), (["11.22.33.44"], 0))

    def test_counts_invalid_lines(self):
        f = io.StringIO("1.2.3.4\nnot-an-ip\n\n5.6.7.8\n")
        self.assertEqual(read_ip_file_ips(f), (["1.2.3.4", "5.6.7.8"], 1))

    def test_ipv6_accepted(self):
        addr = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        self.assertEqual(read_ip_file_ips(io.StringIO(addr)), ([addr], 0))

    def test_empty_file(self):
        self.assertEqual(read_ip_file_ips(io.StringIO("")), ([], 0))


if __name__ == "__main__":
    unittest.main()
