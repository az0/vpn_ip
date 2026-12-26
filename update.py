"""Run independent feed updates and validate the lists before publication."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import requests

from common import clean_line, warn

BASE_URL = 'https://az0-vpnip-public.oooninja.com'
DATA = Path('data')
OUTPUT = DATA / 'output'
COLLECTORS = ('get_addresses_via_api.py', 'get_browsec_github.py',
              'get_browser_extension.py', 'get_pia.py', 'get_cisco_umbrella.py')
# Approximate December 2026 counts for a clean checkout during an R2 outage.
FALLBACK_COUNTS = {'hostname.txt': 24000, 'ip.txt': 14000, 'adguard.txt': 580}
MAX_DROP_PERCENT = 25


def entry_count(path):
    """Count data lines without headers or blank lines."""
    with path.open(encoding='utf-8') as file:
        return sum(bool(clean_line(line)) for line in file)


def check_size(path, previous):
    count = entry_count(path)
    print(f'{path.name} has {count:,} entries, previously {previous:,}')
    if not count or count * 100 < previous * (100 - MAX_DROP_PERCENT):
        raise ValueError(f'{path.name} dropped from {previous:,} to {count:,} entries')


def fetch_reference(name, directory):
    """Fetch the published list. Never overwrite a local list on a failed download."""
    try:
        response = requests.get(f'{BASE_URL}/{name}', timeout=30)
        response.raise_for_status()
        path = directory / name
        path.write_bytes(response.content)
        with path.open(encoding='utf-8') as file:
            if not file.readline().startswith('#') or not any(clean_line(line) for line in file):
                raise ValueError('missing list header or entries')
        return path
    except (requests.RequestException, ValueError) as exc:
        warn(f'Could not download {name} from R2. Keeping any local copy. {exc}')
        return OUTPUT / name


def stage_inputs(work):
    """Give each process its own copy so even a timeout leaves live files intact."""
    staged = work / DATA
    shutil.copytree(DATA / 'input', staged / 'input')
    return staged


def collect(script, previous_hosts, *args):
    """Install validated changes from one collector, including an unchanged success."""
    with tempfile.TemporaryDirectory(dir=DATA) as tmp:
        work = Path(tmp)
        staged = stage_inputs(work)
        if script == 'get_addresses_via_api.py':
            shutil.copy2(DATA / 'get_addresses_via_api.json', staged)
        if script == 'get_cisco_umbrella.py' and previous_hosts.exists():
            (staged / 'output').mkdir()
            shutil.copy2(previous_hosts, staged / 'output')
        try:
            print(f'Running {script}')
            subprocess.run([sys.executable, '-u', str(Path(script).resolve()), *args], cwd=work,
                           check=True, timeout=180 if script == 'get_browsec_github.py' else 600)
            changes = []
            for path in (staged / 'input').glob('*/*.txt'):
                destination = DATA / path.relative_to(staged)
                if destination.exists() and path.read_bytes() == destination.read_bytes():
                    continue
                check_size(path, entry_count(destination) if destination.exists() else 0)
                changes.append((path, destination))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError) as exc:
            warn(f'{script} failed. Keeping previous inputs. {exc}')
            return False
        for path, destination in changes:
            path.replace(destination)
        print(f'{script} succeeded, {len(changes)} files changed')
        return True


def build_lists(references):
    """The publication job uploads data/output and data/cache only after success."""
    with tempfile.TemporaryDirectory(dir=DATA) as tmp:
        work = Path(tmp)
        staged = stage_inputs(work)
        subprocess.run([sys.executable, '-u', str(Path('prepare_final_lists.py').resolve())],
                       cwd=work, check=True)
        for name, fallback in FALLBACK_COUNTS.items():
            old = references[name]
            previous = entry_count(old) if old.exists() else 0
            if not previous:
                warn(f'No previous {name} available. Comparing with {fallback:,} entries.')
            check_size(staged / 'output' / name, previous or fallback)

        # Validate the entire batch before replacing any output or the DNS cache.
        cache = staged / 'cache' / 'ip_cache.json.lzma'
        if not cache.stat().st_size:
            raise ValueError('Empty resolver cache')
        (DATA / 'cache').mkdir(exist_ok=True)
        for name in FALLBACK_COUNTS:
            (staged / 'output' / name).replace(OUTPUT / name)
        cache.replace(DATA / 'cache' / cache.name)


def run_update(directory):
    OUTPUT.mkdir(exist_ok=True)
    actions = bool(os.getenv('GITHUB_ACTIONS'))
    # Only the Umbrella overlap report needs an existing output in GitHub Actions.
    names = ('hostname.txt',) if actions else FALLBACK_COUNTS
    references = {name: fetch_reference(name, directory) for name in names}
    successes = 0
    for script in COLLECTORS:
        # A cached Umbrella list must not conceal a total network outage.
        args = ['--refresh'] if script == 'get_cisco_umbrella.py' and not successes else []
        successes += collect(script, references['hostname.txt'], *args)
    if not successes:
        raise SystemExit('All data sources failed. Stopping the update.')
    print(f'{successes} of {len(COLLECTORS)} collectors succeeded')
    if not actions:
        try:
            subprocess.run(['tldextract', '--update'], check=True, timeout=90)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            warn(f'Could not refresh the public suffix list. Using the cached or bundled copy. {exc}')
        build_lists(references)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        run_update(Path(directory))
