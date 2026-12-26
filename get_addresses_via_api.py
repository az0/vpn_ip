#!/usr/bin/env python3

"""
Get addresses via web service APIs and store in text files.

The configuration file is a JSON file.
"""

import ipaddress
import json
import os
from urllib.parse import urlparse

import requests
from common import clean_line, read_hostnames_from_file, sort_fqdns, warn, write_addresses_to_file

HOSTNAME_IP_ROOT = 'data/input/hostname_ip/'
IP_ROOT = 'data/input/ip/'
JSON_CONFIG_FN = 'data/get_addresses_via_api.json'


def collect_hostnames_and_ips(url, hostname_key, ip_key):
    """Collect hostnames and IP addresses from an API URL"""
    assert isinstance(url, str)
    assert isinstance(hostname_key, (list, tuple))
    assert isinstance(ip_key, (list, tuple))
    print(f'reading {url}')
    response = requests.get(url, timeout=30)
    response.raise_for_status()
    hostnames = []
    ips = set()
    process_json(response.json(), hostnames, ips, hostname_key, ip_key)
    hostnames = {h for h in hostnames if h and '.' in h and not any(c.isspace() for c in h)}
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
    assert isinstance(hostnames, list)
    assert isinstance(ips, set)
    assert isinstance(hostname_key, (list, tuple))
    assert isinstance(ip_key, (list, tuple))
    if isinstance(data, dict):
        for key, value in data.items():
            if key in hostname_key:
                hostnames.extend(extract_hostname(value))
            elif key in ip_key:
                ips.add(value)
            if isinstance(value, (dict, list)):
                process_json(value, hostnames, ips, hostname_key, ip_key)
    elif isinstance(data, list):
        for item in data:
            process_json(item, hostnames, ips, hostname_key, ip_key)


def process_service(service_code, service):
    """Process one service (e.g., WindScribe, ProtonVPN)"""
    print(f'processing {service_code}')
    hostname_fn = os.path.join(HOSTNAME_IP_ROOT, service_code+'_api.txt')
    ip_fn = os.path.join(IP_ROOT, service_code+'_api.txt')
    all_hostnames = set()
    all_ips = set()
    brand = service.get('brand', None)

    failures = 0
    for url in service['urls']:
        try:
            new_hostnames, new_ips = collect_hostnames_and_ips(
                url, service['hostname_key'], service['ip_key'])
        except (requests.RequestException, ValueError, TypeError) as exc:
            print(f"{service_code} could not use {url}. {exc}")
            failures += 1
            continue
        all_hostnames.update(new_hostnames)
        all_ips.update(new_ips)

    if failures:
        warn(f"{service_code} could not refresh {failures} of {len(service['urls'])} endpoints. "
             "Keeping prior entries.")
    if not all_hostnames and not all_ips:
        return False
    print(f'read {len(all_hostnames)} hostnames and {len(all_ips)} IPs from API')
    if all_hostnames:
        if os.path.exists(hostname_fn):
            old_hostnames, old_patterns = read_hostnames_from_file(hostname_fn)
            assert not old_patterns
            all_hostnames.update(old_hostnames)
        write_addresses_to_file(hostname_fn, sort_fqdns(list(all_hostnames)))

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
