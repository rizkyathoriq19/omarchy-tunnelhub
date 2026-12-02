import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

PLUGIN_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

spec = importlib.util.spec_from_file_location('gp_cli', PLUGIN_DIR / 'gp_cli.py')
gp_cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gp_cli)

import permission
import profiles


class GlobalProtectCliTest(unittest.TestCase):
    def test_builds_safe_browser_command(self):
        self.assertEqual(gp_cli.connect_command('vpn.example.org'),
                         ['/usr/bin/sudo', '--', '/usr/bin/gpclient', 'connect',
                          '--browser=default', '--auto-gateway', 'vpn.example.org'])
        for invalid in ('', '-h', 'vpn.example.org;id', 'https://vpn.example.org', 'vpn.example.org\n--help'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                gp_cli.connect_command(invalid)

    def test_builds_gateway_and_tuning_command(self):
        self.assertEqual(
            gp_cli.connect_command('vpn.example.org', gateway='gw.example.org:443',
                                   hip=True, no_dtls=True, force_dpd=60),
            ['/usr/bin/sudo', '--', '/usr/bin/gpclient', 'connect', '--browser=default',
             '--gateway', 'gw.example.org:443', '--hip', '--no-dtls', '--force-dpd', '60',
             'vpn.example.org'])
        for kwargs in ({'gateway': '-gw.example.org'}, {'gateway': 'gw.example.org;id'},
                       {'gateway': 'x' * 129}, {'hip': 'yes'}, {'no_dtls': 1},
                       {'force_dpd': 5}, {'force_dpd': 3601}, {'force_dpd': True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                gp_cli.connect_command('vpn.example.org', **kwargs)

    def test_pauses_on_nonzero_exit_in_tty(self):
        with mock.patch('builtins.input', side_effect=['vpn.example.org', '']) as mock_input, \
                mock.patch.object(gp_cli.subprocess, 'call', return_value=1), \
                mock.patch.object(gp_cli.sys.stdin, 'isatty', return_value=True):
            self.assertEqual(gp_cli.main(), 1)
        self.assertEqual(mock_input.call_count, 2)

    def test_does_not_pause_on_clean_exit(self):
        with mock.patch('builtins.input', side_effect=['vpn.example.org']) as mock_input, \
                mock.patch.object(gp_cli.subprocess, 'call', return_value=0), \
                mock.patch.object(gp_cli.sys.stdin, 'isatty', return_value=True):
            self.assertEqual(gp_cli.main(), 0)
        self.assertEqual(mock_input.call_count, 1)

    def test_pauses_on_invalid_portal_in_tty(self):
        with mock.patch('builtins.input', side_effect=['https://bad', '']) as mock_input, \
                mock.patch.object(gp_cli.sys.stdin, 'isatty', return_value=True):
            self.assertEqual(gp_cli.main(), 1)
        self.assertEqual(mock_input.call_count, 2)


class GlobalProtectProfileTest(unittest.TestCase):
    def test_normalize_portal_strips_scheme_and_rejects_invalid(self):
        self.assertEqual(profiles.gp_normalize_portal('https://vpn.example.org/'), 'vpn.example.org')
        self.assertEqual(profiles.gp_normalize_portal('vpn.example.org:443'), 'vpn.example.org:443')
        for bad in ('', 'https://vpn.example.org/path', 'vpn.example.org;id', '-h'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                profiles.gp_normalize_portal(bad)

    def test_register_and_remove_portal(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = pathlib.Path(tmp) / 'gp-profiles.json'
            with mock.patch.object(profiles, 'GP_STORE', store), \
                    mock.patch.object(profiles, 'gp_status', return_value={
                        'installed': True, 'known': True, 'state': 'disconnected',
                        'connected': False, 'running': False, 'stopping': False,
                        'portal': '', 'interface': '', 'address': '', 'error': '',
                    }):
                self.assertEqual(profiles.gp_register('https://vpn.example.org/'), ['vpn.example.org'])
                self.assertEqual(profiles.gp_register('vpn.example.org'), ['vpn.example.org'])
                self.assertEqual(oct(store.stat().st_mode & 0o777), '0o600')
                res = profiles.gp_remove('vpn.example.org')
                self.assertEqual(res['gp'], [])

    def test_permission_supervisor_allows_gp_actions(self):
        fake_py = os.fsencode(PLUGIN_DIR / 'profiles.py')
        for cmdline, expected in (
            (b'/usr/bin/python3\0' + fake_py + b'\0run-gp\0vpn.example.org\0', True),
            (b'/usr/bin/python3\0' + fake_py + b'\0disconnect-gp\0', True),
            (b'/usr/bin/python3\0' + fake_py + b'\0run-gp\0\0', False),
            (b'/usr/bin/python3\0' + fake_py + b'\0evil\0', False),
        ):
            with self.subTest(cmdline=cmdline), \
                    mock.patch.object(pathlib.Path, 'read_bytes', return_value=cmdline):
                self.assertEqual(permission.supervisor(12345), expected)


class GlobalProtectLogSanitizerTest(unittest.TestCase):
    def test_redacts_secret_fields_and_strips_ansi(self):
        cases = (
            ('\x1b[31mError: cookie=abc123\x1b[0m', 'abc123'),
            ('prelogin-cookie=prelogin-secret', 'prelogin-secret'),
            ('portal-userauthcookie: portal-secret', 'portal-secret'),
            ('Authorization: Bearer bearer-secret', 'bearer-secret'),
            ('Authorization: Basic dXNlcjpwYXNz', 'dXNlcjpwYXNz'),
            ('{"prelogin-cookie":"json-secret"}', 'json-secret'),
            ("'passwd': 'quoted-secret'", 'quoted-secret'),
            ('Set-Cookie: authcookie=set-cookie-secret; Path=/', 'set-cookie-secret'),
            ('<prelogin-cookie>xml-secret</prelogin-cookie>', 'xml-secret'),
            ('<passwd>passwd-secret</passwd>', 'passwd-secret'),
            ('password: hunter2', 'hunter2'),
            ('token=token-secret', 'token-secret'),
            ('secret: secret-value', 'secret-value'),
        )
        for raw, secret in cases:
            with self.subTest(raw=raw):
                cleaned = profiles.gp_sanitize_log_line(raw)
                self.assertNotIn('\x1b', cleaned)
                self.assertNotIn(secret, cleaned)
                self.assertIn('[REDACTED]', cleaned)

    def test_strips_control_characters_and_carriage_returns(self):
        self.assertEqual(profiles.gp_sanitize_log_line('ok\x00\x07 done\r'), 'ok done')


class GlobalProtectLogReasonTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='tunnelhub-gp-log-')
        self.addCleanup(self.tmp.cleanup)
        self.log = pathlib.Path(self.tmp.name) / 'airzy.vpn-gp.log'

    def test_returns_last_sanitized_error_line(self):
        self.log.write_text('start\nConnected\nError: cookie=topsecret\n')
        with mock.patch.object(profiles, 'GP_LOG_FILE', self.log):
            reason = profiles.gp_last_log_reason()
        self.assertIn('Error:', reason)
        self.assertIn('[REDACTED]', reason)
        self.assertNotIn('topsecret', reason)
        self.assertLessEqual(len(reason), 180)

    def test_falls_back_to_last_non_empty_line(self):
        self.log.write_text('\nhello there\n\n')
        with mock.patch.object(profiles, 'GP_LOG_FILE', self.log):
            self.assertEqual(profiles.gp_last_log_reason(), 'hello there')

    def test_truncates_long_reason(self):
        self.log.write_text('error ' + 'x' * 500 + '\n')
        with mock.patch.object(profiles, 'GP_LOG_FILE', self.log):
            self.assertEqual(len(profiles.gp_last_log_reason()), 180)

    def test_refuses_symlinks_and_missing_files(self):
        target = pathlib.Path(self.tmp.name) / 'target.log'
        target.write_text('Error: leaked\n')
        self.log.symlink_to(target)
        with mock.patch.object(profiles, 'GP_LOG_FILE', self.log):
            self.assertEqual(profiles.gp_last_log_reason(), '')
        with mock.patch.object(profiles, 'GP_LOG_FILE', pathlib.Path(self.tmp.name) / 'missing.log'):
            self.assertEqual(profiles.gp_last_log_reason(), '')

    def test_does_not_block_on_fifo(self):
        fifo = pathlib.Path(self.tmp.name) / 'fifo.log'
        os.mkfifo(fifo)
        with mock.patch.object(profiles, 'GP_LOG_FILE', fifo):
            self.assertEqual(profiles.gp_last_log_reason(), '')


class GlobalProtectLogWriterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='tunnelhub-gp-log-')
        self.addCleanup(self.tmp.cleanup)
        self.log = pathlib.Path(self.tmp.name) / 'airzy.vpn-gp.log'

    def test_writes_mode_0600_bounded_sanitized_lines(self):
        fd = profiles._gp_log_start(self.log)
        self.assertIsNotNone(fd)
        lines = __import__('collections').deque(maxlen=profiles.GP_LOG_MAX_LINES)
        try:
            with mock.patch('sys.stderr', io.StringIO()):
                for index in range(250):
                    profiles._gp_log_emit(fd, lines, f'line {index} cookie=secret-{index}')
        finally:
            os.close(fd)
        text = self.log.read_text()
        rows = text.splitlines()
        self.assertEqual(len(rows), 200)
        self.assertTrue(rows[0].startswith('line 50 '))
        self.assertNotIn('secret-50', text)
        self.assertLessEqual(len(text.encode()), profiles.GP_LOG_MAX_BYTES)
        self.assertEqual(oct(self.log.stat().st_mode & 0o777), '0o600')

    def test_refuses_symlink_without_touching_target(self):
        target = pathlib.Path(self.tmp.name) / 'target.log'
        target.write_text('keep\n')
        self.log.symlink_to(target)
        self.assertIsNone(profiles._gp_log_start(self.log))
        self.assertEqual(target.read_text(), 'keep\n')

    def test_refuses_fifo(self):
        fifo = pathlib.Path(self.tmp.name) / 'fifo.log'
        os.mkfifo(fifo)
        self.assertIsNone(profiles._gp_log_start(fifo))


class GlobalProtectSupervisorTest(unittest.TestCase):
    def _run(self, script, log):
        class FakeLease:
            def __enter__(self):
                return '0' * 64

            def __exit__(self, *args):
                return False

        with mock.patch.object(profiles, 'Lease', FakeLease), \
                mock.patch.object(profiles, 'gui_environment', return_value={}), \
                mock.patch('sys.stderr', io.StringIO()):
            return profiles.supervise_gp(['/bin/sh', '-c', script], log)

    def test_supervise_gp_logs_sanitized_pty_output(self):
        with tempfile.TemporaryDirectory(prefix='tunnelhub-gp-log-') as tmp:
            log = pathlib.Path(tmp) / 'airzy.vpn-gp.log'
            code = self._run("printf '\\033[31mError: cookie=pty-secret\\033[0m\\n'", log)
            self.assertEqual(code, 0)
            text = log.read_text()
            self.assertEqual(text.strip(), 'Error: cookie=[REDACTED]')
            self.assertNotIn('pty-secret', text)
            self.assertEqual(oct(log.stat().st_mode & 0o777), '0o600')

    def test_supervise_gp_flushes_partial_line(self):
        with tempfile.TemporaryDirectory(prefix='tunnelhub-gp-log-') as tmp:
            log = pathlib.Path(tmp) / 'airzy.vpn-gp.log'
            self.assertEqual(self._run("printf 'Error: token=partial-secret'", log), 0)
            self.assertEqual(log.read_text().strip(), 'Error: token=[REDACTED]')


class GlobalProtectOptionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='tunnelhub-gp-')
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.store = root / 'gp-profiles.json'
        self.options = root / 'gp-options.json'
        for patcher in (mock.patch.object(profiles, 'GP_STORE', self.store),
                        mock.patch.object(profiles, 'GP_OPTIONS_STORE', self.options)):
            patcher.start()
            self.addCleanup(patcher.stop)
        profiles.gp_register('vpn.example.org')

    def test_round_trip_keeps_profile_store_as_string_list(self):
        entry = profiles.gp_options_set('vpn.example.org', 'gw.example.org', True, True, 30)
        self.assertEqual(entry, {'gateway': 'gw.example.org', 'hip': True,
                                 'noDtls': True, 'forceDpd': 30})
        self.assertEqual(profiles.gp_options_load(), {'vpn.example.org': entry})
        self.assertEqual(profiles.gp_options_get('vpn.example.org'), entry)
        self.assertEqual(profiles.gp_options_get('other.example.org'), profiles.GP_DEFAULT_OPTIONS)
        self.assertEqual(json.loads(self.store.read_text()), ['vpn.example.org'])
        self.assertEqual(oct(self.options.stat().st_mode & 0o777), '0o600')

    def test_rejects_invalid_options(self):
        for kwargs in ({'gateway': '-gw.example.org'},
                       {'gateway': 'gw.example.org;id'},
                       {'gateway': 'gw\n.example.org'},
                       {'gateway': 'x' * 129},
                       {'hip': 'true'},
                       {'noDtls': 1},
                       {'forceDpd': 5},
                       {'forceDpd': 3601},
                       {'forceDpd': True},
                       {'forceDpd': '30'}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                profiles.gp_options_set('vpn.example.org', **kwargs)
        self.assertEqual(profiles.gp_options_load(), {})

    def test_rejects_unregistered_portal(self):
        with self.assertRaises(ValueError):
            profiles.gp_options_set('other.example.org', 'gw.example.org')
        self.assertFalse(self.options.exists())

    def test_load_rejects_malformed_registry(self):
        self.options.write_text('{"vpn.example.org": {"gateway": "-bad"}}')
        with self.assertRaises(ValueError):
            profiles.gp_options_load()

    def test_store_refuses_symlink(self):
        target = pathlib.Path(self.tmp.name) / 'target.json'
        self.options.symlink_to(target)
        with self.assertRaises(ValueError):
            profiles.gp_options_set('vpn.example.org', 'gw.example.org')
        self.assertFalse(target.exists())

    def test_bool_arg_accepts_panel_values(self):
        for value in ('1', 'true', 'TRUE', 'yes', 'on'):
            self.assertTrue(profiles.gp_bool_arg(value))
        for value in ('0', 'false', 'no', 'off', ''):
            self.assertFalse(profiles.gp_bool_arg(value))
        with self.assertRaises(ValueError):
            profiles.gp_bool_arg('maybe')

    def test_remove_cleans_options(self):
        profiles.gp_options_set('vpn.example.org', 'gw.example.org', True, False, 10)
        with mock.patch.object(profiles, 'gp_status', return_value={
                'installed': True, 'known': True, 'state': 'disconnected',
                'connected': False, 'running': False, 'stopping': False,
                'portal': '', 'interface': '', 'address': '', 'error': ''}):
            result = profiles.gp_remove('vpn.example.org')
        self.assertEqual(result['gp'], [])
        self.assertEqual(profiles.gp_options_load(), {})
        self.assertFalse(self.options.exists())
        self.assertEqual(json.loads(self.store.read_text()), [])

    def test_remove_keeps_other_portal_options(self):
        profiles.gp_register('other.example.org')
        profiles.gp_options_set('vpn.example.org', 'gw1.example.org')
        profiles.gp_options_set('other.example.org', 'gw2.example.org')
        with mock.patch.object(profiles, 'gp_status', return_value={
                'installed': True, 'known': True, 'state': 'disconnected',
                'connected': False, 'running': False, 'stopping': False,
                'portal': '', 'interface': '', 'address': '', 'error': ''}):
            profiles.gp_remove('vpn.example.org')
        self.assertEqual(profiles.gp_options_load(),
                         {'other.example.org': {'gateway': 'gw2.example.org', 'hip': False,
                                                'noDtls': False, 'forceDpd': 0}})


class GlobalProtectConnectCommandTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(profiles, 'require', side_effect=lambda name: name)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_default_uses_auto_gateway(self):
        self.assertEqual(profiles.gp_connect_command('vpn.example.org'),
                         ['/usr/bin/sudo', '-A', '--', 'gpclient', 'connect',
                          '--browser=default', '--auto-gateway', '--interface', 'gp0',
                          'vpn.example.org'])

    def test_gateway_and_tuning_flags(self):
        command = profiles.gp_connect_command('vpn.example.org', {
            'gateway': 'gw.example.org:443', 'hip': True, 'noDtls': True, 'forceDpd': 45})
        self.assertNotIn('--auto-gateway', command)
        self.assertEqual(command[command.index('--gateway') + 1], 'gw.example.org:443')
        self.assertIn('--hip', command)
        self.assertIn('--no-dtls', command)
        self.assertEqual(command[command.index('--force-dpd') + 1], '45')
        self.assertEqual(command[-1], 'vpn.example.org')

    def test_rejects_invalid_inputs(self):
        for portal, options in (('vpn.example.org;id', {}),
                                ('vpn.example.org', {'gateway': '--help'}),
                                ('vpn.example.org', {'gateway': 'gw;id'}),
                                ('vpn.example.org', {'gateway': 'x' * 129}),
                                ('vpn.example.org', {'forceDpd': 9}),
                                ('vpn.example.org', {'forceDpd': 3601}),
                                ('vpn.example.org', {'hip': 1})):
            with self.subTest(portal=portal, options=options), self.assertRaises(ValueError):
                profiles.gp_connect_command(portal, options)


class GlobalProtectOperationStatusTest(unittest.TestCase):
    def _status(self, code, reason):
        completed = mock.Mock(returncode=0, stdout=(
            'LoadState=loaded\nActiveState=failed\nSubState=failed\n'
            f'Result=exit-code\nExecMainStatus={code}\nMainPID=0\n'))
        with mock.patch.object(profiles, 'require', side_effect=lambda name: name), \
                mock.patch.object(profiles.subprocess, 'run', return_value=completed), \
                mock.patch.object(profiles, 'gp_last_log_reason', return_value=reason):
            return profiles.gp_operation_status()

    def test_failed_operation_surfaces_sanitized_reason(self):
        op = self._status('1', 'Error: gateway unreachable')
        self.assertEqual(op['error'], 'GlobalProtect disconnected: Error: gateway unreachable')

    def test_failed_operation_without_reason_keeps_default(self):
        op = self._status('1', '')
        self.assertEqual(op['error'],
                         'GlobalProtect connection failed or sudo/browser sign-in was cancelled.')

    def test_missing_gui_prerequisites_keep_fixed_message(self):
        op = self._status('6', 'Error: ignored')
        self.assertEqual(op['error'],
                         'GlobalProtect GUI prerequisites are missing. Check gpclient, sudo, and display.')


class GlobalProtectCliContractTest(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.mkdtemp(prefix='tunnelhub-gp-state-')
        self.addCleanup(shutil.rmtree, self.state, True)
        self.env = dict(os.environ, XDG_STATE_HOME=self.state)

    def run_cli(self, *args):
        return subprocess.run(['/usr/bin/python3', str(PLUGIN_DIR / 'profiles.py'), *args],
                              capture_output=True, text=True, env=self.env, timeout=30)

    def test_set_options_contract_and_list_payload(self):
        out = self.run_cli('add-gp', 'vpn.example.org')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout)['gp'], ['vpn.example.org'])

        out = self.run_cli('set-gp-options', 'vpn.example.org', 'gw.example.org', '1', '0', '90')
        self.assertEqual(out.returncode, 0, out.stderr)
        payload = json.loads(out.stdout)
        self.assertEqual(payload['gpOptions'], {'vpn.example.org': {
            'gateway': 'gw.example.org', 'hip': True, 'noDtls': False, 'forceDpd': 90}})
        self.assertEqual(payload['message'], "GlobalProtect options saved for 'vpn.example.org'.")

        out = self.run_cli('list')
        self.assertEqual(out.returncode, 0, out.stderr)
        payload = json.loads(out.stdout)
        self.assertEqual(payload['gp'], ['vpn.example.org'])
        self.assertEqual(payload['gpOptions'], {'vpn.example.org': {
            'gateway': 'gw.example.org', 'hip': True, 'noDtls': False, 'forceDpd': 90}})

        state_dir = pathlib.Path(self.state) / 'airzy.vpn'
        self.assertEqual(json.loads((state_dir / 'gp-profiles.json').read_text()),
                         ['vpn.example.org'])
        self.assertEqual(oct((state_dir / 'gp-options.json').stat().st_mode & 0o777), '0o600')

    def test_set_options_rejects_unregistered_portal(self):
        out = self.run_cli('set-gp-options', 'vpn.example.org', '', 'false', 'false', '0')
        self.assertEqual(out.returncode, 1)
        self.assertEqual(json.loads(out.stdout),
                         {'error': 'GlobalProtect portal is not registered. Add it first.'})


class GlobalProtectGatewayDiscoveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = pathlib.Path(self.tmp.name) / 'gp-profiles.json'
        self.options = pathlib.Path(self.tmp.name) / 'gp-options.json'
        self.gateways = pathlib.Path(self.tmp.name) / 'gp-gateways.json'
        for name, path in (('GP_STORE', self.store), ('GP_OPTIONS_STORE', self.options),
                           ('GP_GATEWAYS_STORE', self.gateways)):
            patcher = mock.patch.object(profiles, name, path)
            patcher.start()
            self.addCleanup(patcher.stop)
        profiles.gp_register('vpn.example.org')

    def test_parses_inquire_select_and_info_lines(self):
        sample = (
            "\x1b[32m?\x1b[0m Which gateway do you want to connect to?\n"
            "> Belgium (vpn-be.example.org)\n"
            "  Indonesia (vpn-id.example.org)\n"
            "[↑↓ to move, enter to select, type to filter]\n"
            "INFO Connecting to the selected gateway: Singapore (vpn-sg.example.org)\n"
        )
        found = profiles.gp_parse_gateways_from_text(sample)
        self.assertEqual(found, [
            {'name': 'Belgium', 'address': 'vpn-be.example.org'},
            {'name': 'Indonesia', 'address': 'vpn-id.example.org'},
            {'name': 'Singapore', 'address': 'vpn-sg.example.org'},
        ])

    def test_gateways_merge_0600_and_cleanup_on_remove(self):
        merged = profiles.gp_gateways_merge('vpn.example.org', [
            {'name': 'Belgium', 'address': 'vpn-be.example.org'},
            {'name': 'Indonesia', 'address': 'vpn-id.example.org'},
            {'name': 'Belgium', 'address': 'vpn-be.example.org'},
        ])
        self.assertEqual(len(merged), 2)
        self.assertEqual(oct(self.gateways.stat().st_mode & 0o777), '0o600')
        with mock.patch.object(profiles, 'gp_status', return_value={
                'installed': True, 'known': True, 'state': 'disconnected',
                'connected': False, 'running': False, 'stopping': False,
                'portal': '', 'interface': '', 'address': '', 'error': '',
        }):
            res = profiles.gp_remove('vpn.example.org')
        self.assertEqual(res['gpGateways'], {})
        self.assertFalse(self.gateways.exists())

    def test_gateways_store_refuses_symlink(self):
        target = pathlib.Path(self.tmp.name) / 'target.json'
        self.gateways.symlink_to(target)
        with self.assertRaises(ValueError):
            profiles.gp_gateways_merge('vpn.example.org', [
                {'name': 'Belgium', 'address': 'vpn-be.example.org'},
            ])
        self.assertFalse(target.exists())

    def test_permission_supervisor_allows_discover_gp_gateways(self):
        fake_py = os.fsencode(PLUGIN_DIR / 'profiles.py')
        for cmdline, expected in (
            (b'/usr/bin/python3\0' + fake_py + b'\0discover-gp-gateways\0vpn.example.org\0', True),
            (b'/usr/bin/python3\0' + fake_py + b'\0discover-gp-gateways\0\0', False),
        ):
            with self.subTest(cmdline=cmdline), \
                    mock.patch.object(pathlib.Path, 'read_bytes', return_value=cmdline):
                self.assertEqual(permission.supervisor(12345), expected)


if __name__ == '__main__':
    unittest.main()
