"""Offline tests for feed failures, staged replacements, and the publication guard."""

from contextlib import chdir
from datetime import date, timedelta
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import requests

from common import read_hostnames_from_file, warn
import get_addresses_via_api as api
import get_cisco_umbrella
import get_pia
import update


class TestHostnameExpiration(unittest.TestCase):
    def setUp(self):
        self.services = json.loads(Path(api.JSON_CONFIG_FN).read_text(encoding='utf-8'))
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(root))
        self.enterContext(patch.dict(os.environ, GITHUB_ACTIONS=''))
        Path(api.MISC_FN).parent.mkdir(parents=True)
        Path(api.MISC_FN).write_text(
            '# Brand: Hoxx VPN\n||example.org^\n# Brand: SetupVPN\n||setupvpn.com^\n')
        Path(api.HOSTNAME_IP_ROOT).mkdir()
        Path(api.IP_ROOT).mkdir()
        self.hosts = Path(api.HOSTNAME_IP_ROOT) / 'hoxx_api.txt'
        self.get = self.enterContext(patch('requests.get'))
        self.today = date(2026, 12, 1)

    def refresh(self, day, *responses, code='hoxx'):
        service = self.services[code]
        service['urls'] = [f'mirror{i}' for i in range(len(responses))]
        self.get.return_value.json.side_effect = responses
        return api.process_service(code, service, today=self.today + timedelta(days=day))

    @staticmethod
    def inventory(*hosts):
        return {'data': {'uibase': ['https://account1.example.org'],
                         'mainbase': ['https://api.example.org', *hosts],
                         'tierbase': ['https://cdn.example.org']}}

    def test_missing_since_lifecycle(self):
        self.hosts.write_text('abcd.example.org\nz1234.example.org\n')
        self.refresh(0, self.inventory())
        initial = self.hosts.read_text()
        self.assertEqual(initial.count('# missing_since=2026-12-01'), 2)
        # Sorting and list generation must only see the hostname.
        hosts, patterns = read_hostnames_from_file(str(self.hosts))
        self.assertIn('abcd.example.org', hosts)
        self.assertFalse(patterns)
        self.refresh(6, self.inventory())
        self.assertEqual(self.hosts.read_text(), initial)
        self.refresh(7, self.inventory(), self.inventory('ABCD.example.org'))
        self.assertNotIn('z1234.example.org', self.hosts.read_text())
        self.assertIn('abcd.example.org\n', self.hosts.read_text())
        self.assertNotIn('missing_since', self.hosts.read_text())
        self.refresh(8, self.inventory())
        self.assertIn('abcd.example.org # missing_since=2026-12-09', self.hosts.read_text())

    def test_partial_refresh_can_confirm_presence_but_not_absence(self):
        original = ('abcd.example.org # missing_since=2026-11-01\n'
                    'efgh.example.org # missing_since=2026-11-01\nijkl.example.org\n')
        self.hosts.write_text(original)
        self.assertFalse(self.refresh(0, requests.Timeout(), {}))
        self.assertEqual(self.hosts.read_text(), original)
        for failure in (requests.Timeout(), {}, {'data': {'uibase': ['api.example.org']}}):
            with self.subTest(failure=failure):
                self.hosts.write_text(original)
                self.assertTrue(self.refresh(0, self.inventory('efgh.example.org'), failure))
                text = self.hosts.read_text()
                self.assertIn('abcd.example.org # missing_since=2026-11-01', text)
                self.assertIn('efgh.example.org\n', text)
                self.assertIn('ijkl.example.org\n', text)
        self.hosts.write_text(original)
        self.refresh(0, {'data': {'mainbase': ['abcd.example.org']}})
        self.assertIn('abcd.example.org\n', self.hosts.read_text())
        self.assertIn('efgh.example.org # missing_since=2026-11-01', self.hosts.read_text())

    def test_invalid_date_starts_new_grace_period(self):
        self.hosts.write_text('abcd.example.org # missing_since=unknown\n')
        with patch.object(api, 'warn') as warning:
            self.refresh(0, self.inventory())
        warning.assert_called_once()
        self.assertIn('abcd.example.org # missing_since=2026-12-01', self.hosts.read_text())

    def test_rotation_scope(self):
        permanent = ['www2.example.org', 'abc.example.org', 'abcdef.example.org',
                     'abcd.other.example.org', 'abcd.setupvpn.com', 'a-b1.example.org']
        self.hosts.write_text('\n'.join(permanent))
        self.refresh(0, self.inventory())
        self.assertTrue(set(permanent).issubset(self.hosts.read_text().splitlines()))
        setup = self.hosts.with_name('setupvpn_api.txt')
        setup.write_text('user1.setupvpn.com\nabcd.setupvpn.com\n')
        self.refresh(0, self.inventory(), code='setupvpn')
        self.assertIn('user1.setupvpn.com\n', setup.read_text())
        self.assertIn('abcd.setupvpn.com # missing_since=2026-12-01', setup.read_text())

    def test_large_expiration_preserves_dates_and_new_observations(self):
        self.hosts.write_text(''.join(f'abc{i}.example.org # missing_since=2026-11-01\n' for i in range(8)))
        with patch.object(api, 'warn') as warning:
            self.refresh(0, self.inventory('fresh.example.org'))
        self.assertIn('deferring 8 expirations', warning.call_args.args[0])
        self.assertEqual(self.hosts.read_text().count('missing_since=2026-11-01'), 8)
        self.assertIn('fresh.example.org\n', self.hosts.read_text())

    def test_unconfigured_provider_keeps_prior_hosts(self):
        hosts = self.hosts.with_name('windscribe_api.txt')
        hosts.write_text('abcd.example.org\n')
        self.refresh(0, {'hostname': 'new.example.org', 'ip': '192.0.2.1'}, code='windscribe')
        self.assertEqual(hosts.read_text().splitlines()[1:], ['abcd.example.org', 'new.example.org'])


class TestUpdate(unittest.TestCase):
    def setUp(self):
        # Expected test failures should not create Actions annotations.
        self.enterContext(patch.dict(os.environ, GITHUB_ACTIONS=''))
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(chdir(root))
        for directory in ('input/ip', 'input/hostname_ip', 'output', 'cache'):
            (update.DATA / directory).mkdir(parents=True)
        self.pia = update.DATA / 'input/ip/pia.txt'
        self.pia.write_text('1.2.3.4\n', encoding='utf-8')
        self.hosts = update.OUTPUT / 'hostname.txt'
        self.hosts.write_text('# old\nold.example.org\n', encoding='utf-8')

    @patch.dict(os.environ, GITHUB_ACTIONS='true')
    @patch('builtins.print')
    def test_warning_annotation(self, log):
        warn('50%\n::error::example')
        log.assert_called_once_with('::warning::50%25%0A::error::example')

    @patch('requests.get')
    def test_bad_reference(self, get):
        for content in (b'', b'<html>error</html>', b'# header only\n'):
            get.return_value.content = content
            self.assertEqual(update.fetch_reference('hostname.txt', Path('.')), self.hosts)
        get.side_effect = requests.Timeout()
        self.assertEqual(update.fetch_reference('hostname.txt', Path('.')), self.hosts)
        self.assertEqual(self.hosts.read_text(), '# old\nold.example.org\n')

    @patch('requests.get')
    def test_api_outage_and_partial_recovery(self, get):
        old = update.DATA / 'input/ip/service_api.txt'
        old.write_text('1.2.3.4\n')
        service = {'urls': ['one', 'two'], 'ip_key': ['ip'], 'hostname_key': []}
        get.return_value.json.side_effect = [[], {}, requests.Timeout(), [{'ip': '1.2.3.5'}]]
        self.assertFalse(api.process_service('service', service))
        self.assertEqual(old.read_text(), '1.2.3.4\n')
        self.assertTrue(api.process_service('service', service))
        self.assertEqual(old.read_text().splitlines()[-2:], ['1.2.3.4', '1.2.3.5'])

    @patch('requests.get')
    def test_pia_rejects_empty_or_invalid_data(self, get):
        for body in ('ip,country,time\n', 'header\ninvalid,USA,now'):
            get.return_value.text = body
            with self.assertRaises(ValueError):
                get_pia.fetch_pia_servers()
        self.assertEqual(self.pia.read_text(), '1.2.3.4\n')

    @patch('requests.get')
    def test_failed_umbrella_refresh_preserves_cache(self, get):
        cache = Path('top-1m-cisco-umbrella.zip')
        cache.write_bytes(b'previous')
        get.return_value.content = b'not a zip'
        with patch.dict(os.environ, XDG_CACHE_HOME='.'):
            with self.assertRaises(zipfile.BadZipFile):
                get_cisco_umbrella.get_cisco_umbrella(force_refresh=True)
        get.assert_called_once()
        self.assertEqual(cache.read_bytes(), b'previous')

    def test_collector_exit_and_unchanged_data(self):
        script = Path('source.py')
        write = "from pathlib import Path\nPath('data/input/ip/pia.txt').write_text('1.2.3.5\\n')\n"
        script.write_text(write + 'raise SystemExit(1)\n')
        self.assertFalse(update.collect(script.name, self.hosts))
        self.assertEqual(self.pia.read_text(), '1.2.3.4\n')
        script.write_text(write)
        self.assertTrue(update.collect(script.name, self.hosts))
        self.assertEqual(self.pia.read_text(), '1.2.3.5\n')
        self.assertTrue(update.collect(script.name, self.hosts))

    def test_reject_partial_collector_output(self):
        self.pia.write_text('1.2.3.4\n1.2.3.5\n')
        script = Path('source.py')
        script.write_text("from pathlib import Path\n"
                          "Path('data/input/ip/new.txt').write_text('1.2.3.6\\n')\n"
                          "Path('data/input/ip/pia.txt').write_text('1.2.3.5\\n')\n")
        self.assertFalse(update.collect(script.name, self.hosts))
        self.assertEqual(self.pia.read_text(), '1.2.3.4\n1.2.3.5\n')
        self.assertFalse((self.pia.parent / 'new.txt').exists())

    @patch.dict(os.environ, GITHUB_ACTIONS='true')
    @patch('update.fetch_reference')
    @patch('update.collect')
    @patch('update.build_lists')
    def test_actions_requires_one_working_collector(self, build, collect, fetch):
        fetch.return_value = self.hosts
        collect.return_value = False
        with self.assertRaises(SystemExit):
            update.run_update(Path('.'))
        collect.assert_called_with('get_cisco_umbrella.py', self.hosts, '--refresh')
        collect.side_effect = [True] + [False] * (len(update.COLLECTORS) - 1)
        update.run_update(Path('.'))
        collect.assert_called_with('get_cisco_umbrella.py', self.hosts)
        build.assert_not_called()

    @patch('subprocess.run')
    def test_validate_all_lists_before_replacing_any(self, run):
        old = {name: update.OUTPUT / name for name in update.FALLBACK_COUNTS}
        for path in old.values():
            path.write_text('# header\na\nb\nc\nd\n')
        cache = update.DATA / 'cache/ip_cache.json.lzma'
        cache.write_bytes(b'old')

        def generate(command, cwd, check):
            (cwd / update.OUTPUT).mkdir()
            for name in old:
                (cwd / update.OUTPUT / name).write_text('# header\nx\ny\nz\n')
            (cwd / cache).parent.mkdir()
            (cwd / cache).write_bytes(b'new')
            if shrink:
                (cwd / update.OUTPUT / 'adguard.txt').write_text('# header\n\nx\ny\n')

        run.side_effect = generate
        shrink = True
        with self.assertRaisesRegex(ValueError, 'adguard.txt dropped from 4 to 2'):
            update.build_lists(old)
        for path in old.values():
            self.assertEqual(path.read_text(), '# header\na\nb\nc\nd\n')
        self.assertEqual(cache.read_bytes(), b'old')
        shrink = False
        update.build_lists(old)
        self.assertEqual(cache.read_bytes(), b'new')
        self.assertTrue(all(update.entry_count(path) == 3 for path in old.values()))

    @patch('subprocess.run', side_effect=subprocess.TimeoutExpired('source', 10))
    def test_timeout(self, _run):
        self.assertFalse(update.collect('source.py', self.hosts))
        self.assertEqual(self.pia.read_text(), '1.2.3.4\n')
