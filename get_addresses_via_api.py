#!/usr/bin/env python3

"""
Get addresses via web service APIs and store in text files.

The configuration file is a JSON file.
"""

import datetime
import ipaddress
import json
import os
import re
from urllib.parse import urlparse

import requests
from common import (clean_line, excessive_drop, read_hostnames_from_file, sort_fqdns,
                    warn, write_addresses_to_file)

HOSTNAME_IP_ROOT = 'data/input/hostname_ip/'
IP_ROOT = 'data/input/ip/'
JSON_CONFIG_FN = 'data/get_addresses_via_api.json'
MISC_FN = 'data/input/hostname_only/misc.txt'


def collect_hostnames_and_ips(url, hostname_key, ip_key, observed_keys=None):
    """Collect addresses and optionally record which fields supplied valid hostnames."""
    assert isinstance(url, str)
    assert isinstance(hostname_key, (list, tuple))
    assert isinstance(ip_key, (list, tuple))
    print(f'reading {url}')
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    hostnames = {}
    ips = set()
    process_json(response.json(), hostnames, ips, hostname_key, ip_key)
    if observed_keys is not None:
        observed_keys.update(key for key, values in hostnames.items() if values)
    hostnames = set().union(*hostnames.values())
    ips = {str(ipaddress.ip_address(ip)) for ip in ips if ip}
    if not hostnames and not ips:
        raise ValueError("No addresses in API response")
    return hostnames, ips


def extract_hostname(address_source):
    """Extract hostname from input

    Input can be either a string or a list of strings.
    If a string is a URL, this returns just the hostname

    This returns a list of strings (even if input is a string).
    """
    if isinstance(address_source, str):
        # check if a URL like http: or a hostname like example.com
        if address_source.startswith('http'):
            parsed_url = urlparse(address_source)
            return (parsed_url.hostname,)
        else:
            return (address_source,)
    elif isinstance(address_source, list):
        ret = []
        for item in address_source:
            ret.extend(extract_hostname(item))
        return ret
    else:
        raise ValueError(f"Unexpected input type: {type(address_source)}")


def process_json(data, hostnames, ips, hostname_key, ip_key):
    """Recursively look for hostnames and IP addresses in JSON data"""
    assert isinstance(hostnames, dict)
    assert isinstance(ips, set)
    assert isinstance(hostname_key, (list, tuple))
    assert isinstance(ip_key, (list, tuple))
    if isinstance(data, dict):
        for key, value in data.items():
            if key in hostname_key:
                hostnames.setdefault(key, set()).update(
                    h for h in extract_hostname(value) if h and '.' in h and not any(c.isspace() for c in h))
            elif key in ip_key:
                ips.add(value)
            if isinstance(value, (dict, list)):
                process_json(value, hostnames, ips, hostname_key, ip_key)
    elif isinstance(data, list):
        for item in data:
            process_json(item, hostnames, ips, hostname_key, ip_key)


def rotation_domains(heading):
    """Only consider exact parent domains from this brand's AdGuard rules."""
    domains = set()
    in_section = False
    with open(MISC_FN, encoding='utf-8') as file:
        for line in file:
            if line.startswith('# Brand:'):
                in_section = line.removeprefix('# Brand:').strip() == heading
            elif in_section:
                rule = clean_line(line)
                if rule.startswith('||') and rule.endswith('^'):
                    domains.add(rule[2:-1].lower())
    if not domains:
        raise ValueError(f'No rotation domains for {heading} in {MISC_FN}')
    return domains


def read_hostname_dates(filename):
    """Return prior hostnames with their first observed absence, if any."""
    dates = {}
    if not os.path.exists(filename):
        return dates
    with open(filename, encoding='utf-8') as file:
        for line in file:
            hostname = clean_line(line).lower()
            if '.' not in hostname:
                continue
            if hostname.startswith('|') or hostname.endswith(('^', '|')):
                raise ValueError(f'Unexpected hostname pattern in {filename}')
            comment = line.partition('#')[2].strip()
            since = None
            if comment.startswith('missing_since='):
                try:
                    since = datetime.date.fromisoformat(comment.removeprefix('missing_since='))
                except ValueError:
                    warn(f'Ignoring invalid missing_since date for {hostname}')
            dates[hostname] = since
    return dates


def merge_rotating_hostnames(filename, fresh, policy, complete, today):
    """Track absence from complete upstream inventories independently of DNS."""
    dates = read_hostname_dates(filename)
    previous = len(dates)
    fresh = {host.lower() for host in fresh}
    domains = rotation_domains(policy['brand_heading'])
    expired = set()
    for host in dates.keys() - fresh:
        label, _, parent = host.partition('.')
        if (parent not in domains or len(label) not in policy['label_lengths']
                or not re.fullmatch('[a-z0-9]+', label) or re.fullmatch(policy['permanent_label'], label)):
            dates[host] = None
            continue
        if complete:
            since = dates[host] or today
            dates[host] = since
            if (today - since).days >= policy['days']:
                expired.add(host)

    # Even a partial refresh can confirm that a hostname has returned.
    dates.update(dict.fromkeys(fresh))
    if expired and excessive_drop(len(dates) - len(expired), previous):
        # Keep new observations without rejecting changes for every API provider.
        warn(f'{filename}: deferring {len(expired):,} expirations from {previous:,} entries. '
             'Review the pending reduction.')
    else:
        for host in expired:
            del dates[host]
    print(f'{filename}: {sum(bool(date) for date in dates.values()):,} missing, '
          f'{len(expired):,} due for expiration')
    return [f'{host} # missing_since={dates[host]}' if dates[host] else host
            for host in sort_fqdns(list(dates))]


def process_service(service_code, service, today=None):
    """Process one service (e.g., WindScribe, ProtonVPN)"""
    print(f'processing {service_code}')
    hostname_fn = os.path.join(HOSTNAME_IP_ROOT, service_code+'_api.txt')
    ip_fn = os.path.join(IP_ROOT, service_code+'_api.txt')
    all_hostnames = set()
    all_ips = set()
    brand = service.get('brand', None)
    policy = service.get('expiration')

    failures = 0
    for url in service['urls']:
        observed_keys = set()
        try:
            new_hostnames, new_ips = collect_hostnames_and_ips(
                url, service['hostname_key'], service['ip_key'], observed_keys)
        except (requests.RequestException, ValueError, TypeError) as exc:
            print(f"{service_code} could not use {url}. {exc}")
            failures += 1
            continue
        if policy and not observed_keys.issuperset(service['hostname_key']):
            print(f'{service_code} received an incomplete hostname inventory from {url}')
            failures += 1
        all_hostnames.update(new_hostnames)
        all_ips.update(new_ips)

    if failures:
        warn(f"{service_code} could not refresh {failures} of {len(service['urls'])} endpoints. "
             "Keeping prior entries.")
    if not all_hostnames and not all_ips:
        return False
    print(f'read {len(all_hostnames)} hostnames and {len(all_ips)} IPs from API')
    if all_hostnames:
        if policy:
            today = today or datetime.datetime.now(datetime.UTC).date()
            hostnames = merge_rotating_hostnames(hostname_fn, all_hostnames, policy, not failures, today)
        else:
            if os.path.exists(hostname_fn):
                old_hostnames, old_patterns = read_hostnames_from_file(hostname_fn)
                assert not old_patterns
                all_hostnames.update(old_hostnames)
            hostnames = sort_fqdns(list(all_hostnames))
        write_addresses_to_file(hostname_fn, hostnames)

    if all_ips:
        # Some services split their inventory across endpoints. A partial
        # response cannot establish which previously listed IPs disappeared.
        if failures and os.path.exists(ip_fn):
            with open(ip_fn, encoding='utf-8') as file:
                all_ips.update(ip for line in file if (ip := clean_line(line)))
        write_addresses_to_file(ip_fn, sorted(all_ips), units="IP addresses", brand=brand)
    elif service['ip_key'] and not failures:
        warn(f"{service_code} returned no IPs. Keeping previous IP list.")
    return True


def go():
    """Keep working services even when other providers are unavailable."""
    with open(JSON_CONFIG_FN, encoding='utf-8') as file:
        services = json.load(file)
    successes = sum(process_service(name, service) for name, service in services.items())
    print(f"{successes} of {len(services)} API services returned data")
    if not successes:
        raise SystemExit("All API services failed")


if __name__ == '__main__':
    go()
