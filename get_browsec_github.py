#!/usr/bin/env python3

"""Collect Browsec API hostnames for DNS filtering and report new root domains."""

import os
import re
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

import requests
import tldextract

from common import add_new_hostnames_to_file, read_hostnames_from_file, warn

# Omit the revision after /raw/ so each update follows the current endpoints.
URLS = [
    "https://gist.githubusercontent.com/brwinfo/c89223109562d96b6a3f3e51693b4d87/raw/development.json",
    "https://gist.githubusercontent.com/brwinfo/0d4c6d2ebbe6fd716a43f0ac9d37ce22/raw/production.json",
    "https://gist.githubusercontent.com/brwinfo/57bb84e8dd5ba79059b76d7bd64cbadb/raw/qa.json",
    "https://gist.githubusercontent.com/brwinfo/e5ce6af89e0519e5407407ada07b0cbb/raw/staging.json",
    "https://gist.githubusercontent.com/brwinfo/d603e3d1bc7b98c96d4fe79b61da5b4c/raw/qa3.json",
    "https://gist.githubusercontent.com/brwinfo/8b8d36b124ffa887f77f7e0551242da5/raw/qa2.json",
]
OUTPUT_FILE = 'data/input/hostname_only/browsec_github.txt'
# Use the bundled suffix list so reporting does not depend on another download.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())


def parse_endpoints(data):
    """Accept URL hostnames only. A feed must never supply filtering rules."""
    if not isinstance(data, list):
        raise ValueError("Expected a list of endpoint URLs")
    hosts = set()
    for item in data:
        if not isinstance(item, str):
            continue
        try:
            endpoint = urlparse(item)
            host = (endpoint.hostname or '').rstrip('.')
        except ValueError:
            continue
        if endpoint.scheme not in ('http', 'https') or len(host) > 253:
            continue
        if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                   for label in host.split('.')):
            continue
        if extract_domain(host).top_domain_under_public_suffix:
            hosts.add(host)
    if not hosts:
        raise ValueError("No valid hostnames")
    return hosts


def get_hostnames(urls):
    """Keep usable results if an individual environment is unavailable."""
    hostnames = set()
    for url in urls:
        try:
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            hostnames.update(parse_endpoints(response.json()))
        except (requests.RequestException, ValueError) as exc:
            warn(f"Error fetching or processing {url}: {exc}")
    if not hostnames:
        raise RuntimeError("No Browsec feeds returned valid hostnames")
    return hostnames


def update_hostnames(filename, hosts):
    """Append exact names and flag newly seen domains for manual review."""
    known = []
    if os.path.exists(filename):
        known, _ = read_hostnames_from_file(filename)
    known_domains = {extract_domain(h).top_domain_under_public_suffix for h in known}
    for host in sorted(hosts - set(known)):
        domain = extract_domain(host).top_domain_under_public_suffix
        if domain not in known_domains:
            print(f"Review new Browsec root domain {domain} (seen in {host})")
            known_domains.add(domain)
    # Relative paths in the shared helper default to hostname_ip.
    add_new_hostnames_to_file(os.path.abspath(filename), lambda: hosts)


def main():
    """Update the DNS-only list without adding any shared CDN addresses."""
    update_hostnames(OUTPUT_FILE, get_hostnames(URLS))


class TestBrowsecGithub(unittest.TestCase):
    def test_endpoints(self):
        for url in URLS:
            self.assertRegex(url, r'/raw/[^/]+\.json$')
        hosts = parse_endpoints(['https://E4.bmtr.org/api/', 'https://e4.bmtr.org/',
                                 'https://||example.com^/', 'https://*.example.com',
                                 'https://127.0.0.1', None, 'invalid', 'https://['])
        self.assertEqual(hosts, {'e4.bmtr.org'})

    @patch('requests.get')
    def test_feed_failure(self, fetch):
        fetch.return_value.json.side_effect = [{}, ['https://e4.bmtr.org/api/'], []]
        with patch('builtins.print'):
            self.assertEqual(get_hostnames(['bad', 'good']), {'e4.bmtr.org'})
            with self.assertRaises(RuntimeError):
                get_hostnames(['empty'])

    def test_update_hostnames(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            filename = os.path.join(tmpdir, 'browsec_github.txt')
            with open(filename, 'w', encoding='utf-8') as output:
                output.write('# Brand: Browsec\nold.cloudfront.net\n')
            hosts = {'new.cloudfront.net', 'e4.bmtr.org', 'e5.bmtr.org'}
            with patch('builtins.print') as log:
                update_hostnames(filename, hosts)
                update_hostnames(filename, hosts)
            reviews = [call.args[0] for call in log.call_args_list
                       if call.args[0].startswith('Review')]
            self.assertEqual(reviews, ['Review new Browsec root domain bmtr.org (seen in e4.bmtr.org)'])
            with open(filename, encoding='utf-8') as output:
                self.assertEqual(output.read().splitlines(),
                                 ['# Brand: Browsec', 'old.cloudfront.net', *sorted(hosts)])


if __name__ == '__main__':
    main()
