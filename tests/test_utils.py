"""Tests for the pure host-list parsing helpers in ``linkguardian.utils``."""

from __future__ import annotations

import io
import unittest

from linkguardian.utils import read_domain_list_file, read_hosts_file_domains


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


class ReadDomainListFileTests(unittest.TestCase):
    def test_reads_domains_one_per_line(self):
        f = io.StringIO("bit.ly\ntinyurl.com\n")
        self.assertEqual(read_domain_list_file(f), ["bit.ly", "tinyurl.com"])

    def test_skips_comments_and_blanks(self):
        f = io.StringIO("# list\n\nbit.ly\n\n")
        self.assertEqual(read_domain_list_file(f), ["bit.ly"])

    def test_strips_inline_comment(self):
        f = io.StringIO("bit.ly # known shortener\n")
        self.assertEqual(read_domain_list_file(f), ["bit.ly"])

    def test_keeps_domain_before_inline_comment(self):
        f = io.StringIO("# comment only\nevil.example # note\n")
        self.assertEqual(read_domain_list_file(f), ["evil.example"])

    def test_empty_file(self):
        self.assertEqual(read_domain_list_file(io.StringIO("")), [])


if __name__ == "__main__":
    unittest.main()
