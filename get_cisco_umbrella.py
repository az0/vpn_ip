#!/usr/bin/env python3
"""
Find hostnames from the Umbrella Popularity List that match a list of Adguard patterns
"""

import argparse
import io
import os
from pathlib import Path
import tempfile
import time
import zipfile

import requests

from common import (
    AdguardPatternChecker, Allowlist,
    read_input_hostnames,
    read_hostnames_from_file, sort_fqdns, write_addresses_to_file
)
from resolver import get_progress
from prepare_final_lists import (
    INPUT_HOSTNAME_ONLY_PATTERN, INPUT_HOSTNAME_IP_PATTERN, FINAL_HOSTNAME_FN
)

OUTPUT_FN = 'data/input/hostname_only/cisco_umbrella.txt'
MAX_ZIP_FILE_AGE_DAYS = 7


def get_cisco_umbrella(force_refresh=False):
    """Download and extract the list"""
    tmpdir = os.getenv('XDG_CACHE_HOME', os.getenv('TMPDIR', '/tmp'))
    cache = Path(tmpdir) / 'top-1m-cisco-umbrella.zip'
    refresh = (force_refresh or not cache.exists()
               or time.time() - cache.stat().st_mtime > MAX_ZIP_FILE_AGE_DAYS * 86400)
    if refresh:
        url = 'https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip'
        print(f'downloading from {url} to {cache}')
        response = requests.get(url, timeout=30)
        response.raise_for_status()

    with zipfile.ZipFile(io.BytesIO(response.content) if refresh else cache) as archive:
        with archive.open('top-1m.csv') as csv_file:
            cisco_hostnames = [line.decode('utf-8').split(',')[1].strip() for line in csv_file]
    if not cisco_hostnames or not all(cisco_hostnames):
        raise ValueError("Empty Umbrella list or missing hostnames")
    if refresh:
        with tempfile.TemporaryDirectory(dir=tmpdir) as tmp:
            path = Path(tmp) / cache.name
            path.write_bytes(response.content)
            path.replace(cache)

    print(f'read {len(cisco_hostnames):,} hostnames from top-1m.csv')
    return cisco_hostnames


def get_all_patterns():
    """Read patterns from all input files"""
    _hostnames_only, patterns_only = read_input_hostnames(INPUT_HOSTNAME_ONLY_PATTERN)
    _hostnames_ip, patterns_ip = read_input_hostnames(INPUT_HOSTNAME_IP_PATTERN)
    return list(set(patterns_only) | set(patterns_ip))


def filter_umbrella_hostnames(cisco_hostnames):
    """Filter hostnames based on patterns and write to file"""
    adguard_patterns = set(get_all_patterns())
    adguard_checker = AdguardPatternChecker(list(adguard_patterns))
    hostnames_matching_pattern = []

    # Pre-compile hostname pattern check to avoid string formatting in loop
    def pattern_format(hostname): return f"||{hostname}^"

    pbar = get_progress(len(cisco_hostnames))

    for hostname in cisco_hostnames:
        # Do not add example.com if ||example.com^ is a known pattern.
        if adguard_checker.check_fqdn(hostname) and not pattern_format(hostname) in adguard_patterns:
            hostnames_matching_pattern.append(hostname)
        pbar.update(1)

    pbar.close()

    if os.path.exists(OUTPUT_FN):
        prior_hostnames, _ = read_hostnames_from_file(OUTPUT_FN)
    else:
        prior_hostnames = []

    export_hostnames = list(set(hostnames_matching_pattern) | set(prior_hostnames))

    allowlist = Allowlist([])
    export_hostnames = [
        hostname for hostname in export_hostnames if not allowlist.check_hostname_in_allowlist(hostname)]

    write_addresses_to_file(OUTPUT_FN, sort_fqdns(export_hostnames))


def analyze_overlap(cisco_hostnames):
    """Analyze overlap with final list"""
    if not os.path.exists(FINAL_HOSTNAME_FN):
        print('Skipping the overlap report because the previous hostname list is unavailable.')
        return
    final_hostnames, _ = read_hostnames_from_file(FINAL_HOSTNAME_FN)
    print(f'count of final hostnames: {len(final_hostnames):,}')
    keep_top = 2000
    cisco_top_1k = cisco_hostnames[:keep_top]
    overlap = [hostname for hostname in cisco_top_1k if hostname in final_hostnames]
    print(f'Overlap Umbrella {keep_top} vs final list: {len(overlap):,} hostnames')
    if overlap:
        print('The first 10 overlap hostnames are:')
        print(overlap[:10])


def main():
    """Main function"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--refresh', action='store_true', help='Download even if the cache is fresh')
    cisco_hostnames = get_cisco_umbrella(parser.parse_args().refresh)
    filter_umbrella_hostnames(cisco_hostnames)
    analyze_overlap(cisco_hostnames)


if __name__ == '__main__':
    main()
    print('All done')
