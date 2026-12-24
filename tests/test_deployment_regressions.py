"""Safe deployment regressions: temporary files, mocked daemons and loopback only."""

import contextlib
import errno
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from shadowsocks import daemon, local, server, shell, version


class ConfigurationTests(unittest.TestCase):
    def test_json_escapes_and_unicode_are_preserved(self):
        values = ['abc\\def', 'C:\\temp', 'line\nnext', '\b\f\r\t',
                  'quote" and \\"', 'https://example.org/a//b',
                  '\u2603', 'literal \\u2603', '/']
        for value in values:
            for ensure_ascii in (True, False):
                document = json.dumps({'value': value}, ensure_ascii=ensure_ascii)
                with self.subTest(value=value, ensure_ascii=ensure_ascii):
                    self.assertEqual(shell.remove_comment(document), document)
                    self.assertEqual(json.loads(shell.remove_comment(document)),
                                     {'value': value})

    def test_only_comments_outside_strings_are_removed(self):
        document = ('{ // before\r\n "url": "https://example.org//x",'
                    ' "quote": "\\\"//", // after\n "n": 3} // eof')
        self.assertEqual(json.loads(shell.remove_comment(document)),
                         {'url': 'https://example.org//x', 'quote': '"//', 'n': 3})
        # An invalid slash must remain invalid instead of hiding subsequent JSON.
        self.assertEqual(shell.remove_comment('{ / "x": 1 }'), '{ / "x": 1 }')
        self.assertEqual(shell.remove_comment('{} /'), '{} /')

    @unittest.skipUnless(os.name == 'posix', 'Unix-only user option')
    def test_json_control_fields_match_cli_and_password_bytes_are_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'
            path.write_text(json.dumps({
                'server': '127.0.0.1', 'server_ipv6': '[::1]',
                'daemon': 'start', 'user': 'nobody',
                'pid-file': str(Path(directory) / 'server.pid'),
                'log-file': str(Path(directory) / 'server.log'),
                'password': 'p\\a\nss\u2603', 'method': 'aes-256-cfb',
                'protocol_param': '7:p\\a\nss',
                'port_password': {'8389': {'password': 'other\\pass'}}}),
                encoding='utf-8')
            with mock.patch.object(sys, 'argv', ['ssserver', '-c', str(path)]), \
                    mock.patch.object(shell.encrypt, 'try_cipher'):
                config = shell.get_config(False)
            for key in ('daemon', 'user', 'pid-file', 'log-file', 'server_ipv6'):
                self.assertIsInstance(config[key], str, key)
            self.assertEqual(config['server_ipv6'], '::1')
            self.assertEqual(config['password'], 'p\\a\nss\u2603'.encode('utf-8'))
            self.assertEqual(config['protocol_param'], '7:p\\a\nss')
            self.assertEqual(config['port_password']['8389']['password'],
                             b'other\\pass')

    def test_json_network_lists_are_accepted_as_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'
            path.write_text(json.dumps({
                'server': '127.0.0.1',
                'password': 'test-password',
                'method': 'aes-256-cfb',
                'forbidden_ip': '10.0.0.0/8,192.168.0.0/16',
                'ignore_bind': '127.0.0.0/8,::1/128'
            }), encoding='utf-8')
            with mock.patch.object(sys, 'argv', ['ssserver', '-c', str(path)]), \
                    mock.patch.object(shell.encrypt, 'try_cipher'):
                config = shell.get_config(False)
            self.assertIn('10.0.0.1', config['forbidden_ip'])
            self.assertIn('192.168.1.1', config['forbidden_ip'])
            self.assertIn('127.0.0.1', config['ignore_bind'])
            self.assertIn('::1', config['ignore_bind'])

    @unittest.skipUnless(os.name == 'posix', 'Unix daemon controls')
    def test_daemon_accepts_control_values_from_json(self):
        config = shell.parse_json_in_str(
            '{"daemon":"start","pid-file":"/unused.pid","log-file":"/unused.log"}')
        with mock.patch.object(daemon, 'daemon_start') as start:
            daemon.daemon_exec(config)
        start.assert_called_once_with('/unused.pid', '/unused.log')

    @unittest.skipUnless(os.name == 'posix', 'Unix account lookup')
    def test_user_lookup_accepts_utf8_bytes_without_changing_identity(self):
        import pwd
        record = ('nobody', 'x', 123, 456, '', '/', '/bin/false')
        with mock.patch.object(pwd, 'getpwnam', return_value=record) as lookup, \
                mock.patch.object(daemon.os, 'getuid', return_value=123), \
                mock.patch.object(daemon.os, 'setuid') as setuid:
            daemon.set_user(b'nobody')
        lookup.assert_called_once_with('nobody')
        setuid.assert_not_called()


def server_config():
    return dict(server='127.0.0.1', server_port=8388, password=b'test-password',
                port_password={'8388': b'test-password'}, method='aes-256-cfb',
                protocol='origin', protocol_param='', obfs='plain',
                obfs_param='', workers=1, timeout=300, udp_timeout=120,
                udp_cache=64, fast_open=False)


class DebianPackagingTests(unittest.TestCase):
    def test_openssl_dependencies_cover_legacy_and_current_debian_releases(self):
        control = (ROOT / 'debian' / 'control').read_text(encoding='utf-8')
        source_stanza, package_stanza = control.split('\nPackage: shadowsocks', 1)
        build_depends = source_stanza.split('Build-Depends:', 1)[1].split(
            'Standards-Version:', 1)[0]
        package_depends = package_stanza.split('Recommends:', 1)[0]
        self.assertIn('libssl-dev', build_depends)
        self.assertRegex(package_depends, r'libssl1\.1\s*\|')
        self.assertIn('libssl3t64 | libssl3', package_depends)


class StartupTests(unittest.TestCase):
    def run_mocked(self, module, config, tcp_factory, udp_factory):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(module.shell, 'get_config', return_value=config))
        stack.enter_context(mock.patch.object(module.daemon, 'daemon_exec'))
        stack.enter_context(mock.patch.object(module.daemon, 'set_user'))
        stack.enter_context(mock.patch.object(module.signal, 'signal'))
        stack.enter_context(mock.patch.object(module.tcprelay, 'TCPRelay', side_effect=tcp_factory))
        stack.enter_context(mock.patch.object(module.udprelay, 'UDPRelay', side_effect=udp_factory))
        resolver = stack.enter_context(mock.patch.object(module.asyncdns, 'DNSResolver')).return_value
        loop = stack.enter_context(mock.patch.object(module.eventloop, 'EventLoop')).return_value
        return resolver, loop

    def test_tcp_failure_never_runs_event_loop(self):
        resolver, loop = self.run_mocked(server, server_config(),
                                         OSError('TCP occupied'), mock.Mock())
        with self.assertRaises(SystemExit) as error:
            server.main()
        self.assertNotEqual(error.exception.code, 0)
        loop.run.assert_not_called()
        resolver.close.assert_called_once_with()

    def test_udp_failure_rolls_back_tcp(self):
        tcp = mock.Mock()
        resolver, loop = self.run_mocked(server, server_config(),
                                         lambda *a, **kw: tcp, OSError('UDP occupied'))
        with self.assertRaises(SystemExit):
            server.main()
        tcp.close.assert_called_once_with()
        resolver.close.assert_called_once_with()
        loop.run.assert_not_called()

    def test_later_port_failure_rolls_back_all_ports(self):
        config = server_config()
        config['port_password']['8389'] = b'other'
        tcp1, tcp2, udp1 = mock.Mock(), mock.Mock(), mock.Mock()
        resolver, loop = self.run_mocked(server, config, [tcp1, tcp2],
                                         [udp1, OSError('UDP occupied')])
        with self.assertRaises(SystemExit):
            server.main()
        for relay in (tcp1, tcp2, udp1):
            relay.close.assert_called_once_with()
        loop.run.assert_not_called()
        resolver.close.assert_called_once_with()

    def test_explicit_ipv6_failure_is_fatal(self):
        config = server_config()
        config['server_ipv6'] = '::1'
        resolver, loop = self.run_mocked(server, config, OSError('IPv6 occupied'), mock.Mock())
        with self.assertRaises(SystemExit):
            server.main()
        loop.run.assert_not_called()
        resolver.close.assert_called_once_with()

    def test_local_udp_failure_rolls_back_tcp(self):
        config = server_config()
        config.update(local_address='127.0.0.1', local_port=1080)
        tcp = mock.Mock()
        resolver, loop = self.run_mocked(local, config, lambda *a, **kw: tcp,
                                         OSError('UDP occupied'))
        with self.assertRaises(SystemExit):
            local.main()
        tcp.close.assert_called_once_with()
        resolver.close.assert_called_once_with()
        loop.run.assert_not_called()

    def test_complete_startup_and_shutdown_close_resources(self):
        tcp, udp = mock.Mock(), mock.Mock()
        resolver, loop = self.run_mocked(server, server_config(),
                                         lambda *a, **kw: tcp, lambda *a, **kw: udp)
        server.main()
        loop.run.assert_called_once_with()
        for resource in (tcp, udp, resolver):
            resource.close.assert_called_once_with()

    def test_ipv6_dual_stack_skips_only_covered_transports(self):
        config = server_config()
        config.update(server='0.0.0.0', server_ipv6=b'[::]')
        tcp, udp = mock.Mock(), mock.Mock()
        for relay in (tcp, udp):
            relay._server_socket.family = socket.AF_INET6
            relay._server_socket.getsockopt.return_value = 0
        resolver, loop = self.run_mocked(server, config, [tcp], [udp])
        server.main()
        self.assertEqual(server.tcprelay.TCPRelay.call_args[0][0]['server'], '::')
        self.assertEqual(server.udprelay.UDPRelay.call_args[0][0]['server'], '::')
        self.assertEqual(server.tcprelay.TCPRelay.call_count, 1)
        self.assertEqual(server.udprelay.UDPRelay.call_count, 1)
        loop.run.assert_called_once_with()

    def test_ipv6_only_sockets_still_require_ipv4(self):
        config = server_config()
        config.update(server='0.0.0.0', server_ipv6='::')
        tcp6, udp6, tcp4, udp4 = [mock.Mock() for unused in range(4)]
        for relay in (tcp6, udp6):
            relay._server_socket.family = socket.AF_INET6
            relay._server_socket.getsockopt.return_value = 1
        self.run_mocked(server, config, [tcp6, tcp4], [udp6, udp4])
        server.main()
        self.assertEqual(server.tcprelay.TCPRelay.call_count, 2)
        self.assertEqual(server.udprelay.UDPRelay.call_count, 2)
        for relay in (tcp6, udp6, tcp4, udp4):
            relay.close.assert_called_once_with()

    def test_unavailable_ipv6_wildcard_falls_back_to_complete_ipv4_pair(self):
        config = server_config()
        config.update(server='0.0.0.0', server_ipv6='::')
        tcp6, tcp4, udp4 = mock.Mock(), mock.Mock(), mock.Mock()
        resolver, loop = self.run_mocked(server, config, [tcp6, tcp4],
                                         [OSError(errno.EAFNOSUPPORT, 'no IPv6'), udp4])
        server.main()
        for relay in (tcp6, tcp4, udp4):
            relay.close.assert_called_once_with()
        tcp6.add_to_loop.assert_not_called()
        tcp4.add_to_loop.assert_called_once_with(loop)
        udp4.add_to_loop.assert_called_once_with(loop)
        loop.run.assert_called_once_with()

    def test_ipv6_wildcard_conflict_is_not_treated_as_ipv4_only_host(self):
        config = server_config()
        config.update(server='0.0.0.0', server_ipv6='::')
        resolver, loop = self.run_mocked(server, config,
                                         OSError(errno.EADDRINUSE, 'occupied'), mock.Mock())
        with self.assertRaises(SystemExit):
            server.main()
        loop.run.assert_not_called()
        self.assertEqual(server.tcprelay.TCPRelay.call_count, 1)

    def test_explicit_ipv6_address_does_not_silently_fall_back(self):
        config = server_config()
        config['server_ipv6'] = '::1'
        resolver, loop = self.run_mocked(server, config,
                                         OSError(errno.EADDRNOTAVAIL, 'no IPv6'), mock.Mock())
        with self.assertRaises(SystemExit):
            server.main()
        loop.run.assert_not_called()

    def test_daemon_is_not_started_until_listeners_succeed(self):
        config = server_config()
        config['daemon'] = 'start'
        self.run_mocked(server, config, OSError('occupied'), mock.Mock())
        with self.assertRaises(SystemExit):
            server.main()
        server.daemon.daemon_exec.assert_not_called()

    def test_restart_stops_previous_daemon_before_start_is_deferred(self):
        config = dict(daemon=b'restart', **{'pid-file': b'/unused.pid'})
        with mock.patch.object(daemon, 'daemon_stop') as stop:
            prepared = daemon.prepare_daemon(config)
        stop.assert_called_once_with('/unused.pid')
        self.assertEqual(prepared['daemon'], 'start')
        self.assertEqual(config['daemon'], b'restart')

    @unittest.skipUnless(os.name == 'posix', 'Unix-only daemon mode')
    def test_stop_does_not_open_listeners(self):
        config = server_config()
        config.update(daemon='stop', **{'pid-file': '/unused.pid', 'log-file': '/unused.log'})
        with mock.patch.object(server.shell, 'get_config', return_value=config), \
                mock.patch.object(daemon, 'daemon_stop') as stop, \
                mock.patch.object(server.tcprelay, 'TCPRelay') as tcp:
            with self.assertRaises(SystemExit) as result:
                server.main()
        self.assertEqual(result.exception.code, 0)
        stop.assert_called_once_with('/unused.pid')
        tcp.assert_not_called()

    def test_real_tcp_conflict_exits_nonzero(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied, \
                tempfile.TemporaryDirectory() as directory:
            occupied.bind(('127.0.0.1', 0))
            occupied.listen(1)
            port = occupied.getsockname()[1]
            config = Path(directory) / 'config.json'
            config.write_text(json.dumps(dict(server='127.0.0.1', server_port=port,
                                              password='test-password', method='aes-256-cfb')))
            process = subprocess.Popen([sys.executable, str(ROOT / 'shadowsocks/server.py'),
                                        '-c', str(config)], cwd=directory,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                output, errors = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                self.fail('server continued running after a required TCP bind failed')
            self.assertNotEqual(process.returncode, 0, (output, errors))

    def test_real_udp_conflict_releases_tcp_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied, \
                tempfile.TemporaryDirectory() as directory:
            occupied.bind(('127.0.0.1', 0))
            port = occupied.getsockname()[1]
            config = Path(directory) / 'config.json'
            config.write_text(json.dumps(dict(server='127.0.0.1', server_port=port,
                                              password='test-password', method='aes-256-cfb')))
            result = subprocess.run([sys.executable, str(ROOT / 'shadowsocks/server.py'),
                                     '-c', str(config)], cwd=directory,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(('127.0.0.1', port))


class ContainerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('ssr_container', ROOT / 'docker-entrypoint.py')
        cls.entrypoint = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.entrypoint)

    def test_environment_reaches_argv_without_splitting_or_shell_expansion(self):
        environment = dict(SERVER_ADDR='127.0.0.2', SERVER_PORT='12345',
                           PASSWORD='space \\ quote" $() ;\nvalue', METHOD='aes-256-cfb',
                           PROTOCOL='origin', PROTOCOLPARAM='32:space value',
                           OBFS='plain', OBFSPARAM='example.test#X-Test: value', TIMEOUT='456')
        arguments = self.entrypoint.server_arguments([], environment, '/missing/config')
        options = dict(zip(arguments[::2], arguments[1::2]))
        self.assertEqual(options, {'-s': environment['SERVER_ADDR'], '-p': '12345',
                                   '-k': environment['PASSWORD'], '-m': 'aes-256-cfb',
                                   '-O': 'origin', '-G': '32:space value', '-o': 'plain',
                                   '-g': environment['OBFSPARAM'], '-t': '456'})

    def test_cli_overrides_environment_and_config_mode_has_no_hidden_defaults(self):
        args = self.entrypoint.server_arguments(['-p', '23456', '-k', 'cli password'],
                                                {'SERVER_PORT': '1', 'PASSWORD': 'env password'},
                                                '/missing/config')
        self.assertEqual(args.count('-p'), 1)
        self.assertEqual(args[args.index('-p') + 1], '23456')
        self.assertEqual(args[args.index('-k') + 1], 'cli password')
        args = self.entrypoint.server_arguments(['-c', '/mount/custom.json'], {}, '/missing/config')
        self.assertEqual(args, ['-c', '/mount/custom.json'])
        args = self.entrypoint.server_arguments(['-c', '/cli.json'],
                                                {'SSR_CONFIG': '/env.json', 'TIMEOUT': '451'},
                                                '/missing/config')
        self.assertEqual(args, ['-t', '451', '-c', '/cli.json'])

    def test_mounted_config_is_auto_selected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.json'
            path.write_text('{}')
            self.assertEqual(self.entrypoint.server_arguments([], {}, str(path)), ['-c', str(path)])

    def test_environment_mode_requires_password_but_help_does_not(self):
        with self.assertRaises(ValueError):
            self.entrypoint.server_arguments([], {}, '/missing/config')
        self.assertEqual(self.entrypoint.server_arguments(['--version'], {}, '/missing/config'),
                         ['--version'])

    def test_dns_environment_uses_existing_resolver_format(self):
        with tempfile.TemporaryDirectory() as directory:
            self.entrypoint.configure_dns({'DNS_ADDR': '192.0.2.53', 'DNS_ADDR_2': '198.51.100.53'},
                                           directory)
            path = Path(directory) / 'dns.conf'
            self.assertEqual(path.read_text(), '192.0.2.53\n198.51.100.53\n')
            old_directory = os.getcwd()
            try:
                os.chdir(directory)
                resolver = server.asyncdns.DNSResolver()
                self.assertEqual(resolver._servers, [('192.0.2.53', 53), ('198.51.100.53', 53)])
                resolver.close()
            finally:
                os.chdir(old_directory)

    def test_default_dns_and_invalid_overrides_do_not_modify_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'dns.conf'
            path.write_text('192.0.2.1\n')
            self.entrypoint.configure_dns({}, directory)
            self.assertEqual(path.read_text(), '192.0.2.1\n')
            for value in ('::1', 'resolver.example', '192.0.2.1\n8.8.8.8'):
                with self.assertRaises(ValueError):
                    self.entrypoint.configure_dns({'DNS_ADDR': value}, directory)
            self.assertEqual(path.read_text(), '192.0.2.1\n')

    def test_entrypoint_execs_the_current_source(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(sys, 'argv', ['docker-entrypoint.py', '--version']), \
                mock.patch.object(self.entrypoint.os, 'execv') as execute, \
                mock.patch.dict(os.environ, {}, clear=True):
            self.entrypoint.main()
        execute.assert_called_once_with(sys.executable,
                                        [sys.executable, str(ROOT / 'shadowsocks/server.py'), '--version'])


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'Bash deployment helpers')
class ScriptTests(unittest.TestCase):
    def bash(self, command, environment=None, directory=None):
        env = dict(os.environ)
        env.pop('PYTHON', None)
        if environment:
            env.update(environment)
        return subprocess.run([shutil.which('bash'), '-c', '. "$1"; ' + command,
                               'ssr-test', str(ROOT / 'script-utils.sh')],
                              env=env, cwd=directory, capture_output=True, text=True, timeout=15)

    def test_python_override_accepts_versioned_and_space_containing_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / 'python3.10 with spaces'
            executable.symlink_to(sys.executable)
            result = self.bash('ssr_select_python && printf "%s" "$SSR_PYTHON"',
                               {'PYTHON': str(executable)})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, str(executable))

    def test_path_only_versioned_interpreter_is_found(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / 'python3.10'
            executable.symlink_to(sys.executable)
            result = self.bash('ssr_select_python && printf "%s" "$SSR_PYTHON"', {'PATH': directory})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, str(executable))

    def test_missing_explicit_interpreter_fails(self):
        result = self.bash('ssr_select_python', {'PYTHON': '/missing/ssr-python'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not found', result.stderr)

    def test_soft_descriptor_limit_is_capped_without_changing_hard_limit(self):
        result = self.bash('ulimit -S -n 256; ulimit -H -n 256; '
                           'SSR_NOFILE=512000; ssr_limit_nofile && '
                           'printf "%s:%s" "$(ulimit -S -n)" "$(ulimit -H -n)"')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '256:256')
        self.assertIn('capped', result.stderr)

    def test_descriptor_errors_are_propagated(self):
        result = self.bash('ulimit() { if [[ $1 == -H ]]; then printf 256; else return 1; fi; }; '
                           'SSR_NOFILE=100; ssr_limit_nofile')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Unable', result.stderr)

    def helper_tree(self, directory, server_text):
        for name in ('script-utils.sh', 'run.sh', 'logrun.sh', 'stop.sh'):
            shutil.copy2(ROOT / name, Path(directory) / name)
        (Path(directory) / 'server.py').write_text(server_text)

    def test_start_failure_propagates_child_status(self):
        with tempfile.TemporaryDirectory() as directory:
            self.helper_tree(directory, 'import sys\nsys.exit(7)\n')
            result = subprocess.run(['bash', str(Path(directory) / 'run.sh')],
                                    env=dict(os.environ, PYTHON=sys.executable),
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 7, result.stderr)
            self.assertFalse((Path(directory) / '.ssr.pid').exists())
            self.assertFalse((Path(directory) / '.ssr.pid.lock').exists())

    def test_stop_refuses_a_foreign_process(self):
        with tempfile.TemporaryDirectory() as directory:
            self.helper_tree(directory, '')
            path = Path(directory) / '.ssr.pid'
            path.write_text(str(os.getpid()) + '\n')
            result = subprocess.run(['bash', str(Path(directory) / 'stop.sh')],
                                    capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('refusing', result.stderr)
            self.assertTrue(path.exists())

    def test_start_and_stop_only_the_temporary_server(self):
        with tempfile.TemporaryDirectory() as directory:
            self.helper_tree(directory, 'import time\ntime.sleep(30)\n')
            pid_path = Path(directory) / '.ssr.pid'
            try:
                start = subprocess.run(['bash', str(Path(directory) / 'logrun.sh')],
                                       env=dict(os.environ, PYTHON=sys.executable),
                                       capture_output=True, text=True, timeout=10)
                self.assertEqual(start.returncode, 0, start.stderr)
                self.assertTrue(pid_path.exists())
                stop = subprocess.run(['bash', str(Path(directory) / 'stop.sh')],
                                      capture_output=True, text=True, timeout=15)
                self.assertEqual(stop.returncode, 0, stop.stderr)
                self.assertFalse(pid_path.exists())
            finally:
                if pid_path.exists():
                    try:
                        os.kill(int(pid_path.read_text()), 15)
                    except ProcessLookupError:
                        pass

    def test_initialization_uses_ip_only_as_fallback_and_valid_port_upper_bound(self):
        for first in ('', 'inet addr:203.0.113.7  netmask 255.255.255.0\n'):
            with self.subTest(ifconfig=first), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name in ('script-utils.sh', 'initmudbjson.sh'):
                    shutil.copy2(ROOT / name, root / name)
                (root / 'initcfg.sh').write_text('cp apiconfig.py userapiconfig.py\n')
                (root / 'apiconfig.py').write_text("API_INTERFACE = 'old' # modes\nSERVER_PUB_ADDR = '127.0.0.1'\n")
                (root / 'mujson_mgr.py').write_text(
                    'import json, sys\n'
                    'if "-l" in sys.argv: print("IPv6 support")\n'
                    'else:\n'
                    '    with open("created.json", "w") as f: json.dump(sys.argv, f)\n')
                (root / 'random.py').write_text('def randint(low, high): return high\n')
                bindir = root / 'fake-bin'
                bindir.mkdir()
                ifconfig = bindir / 'ifconfig'
                ifconfig.write_text('#!/bin/sh\nprintf %s ' + "'" + first + "'\n")
                ifconfig.chmod(0o755)
                ip = bindir / 'ip'
                ip.write_text('#!/bin/sh\nprintf called > "$INIT_TRACE"\n'
                              'printf "2: eth0 inet 198.51.100.7/24 scope global eth0\\n"\n')
                ip.chmod(0o755)
                env = dict(os.environ, PYTHON=sys.executable,
                           PATH=str(bindir) + os.pathsep + os.environ['PATH'],
                           INIT_TRACE=str(root / 'ip-called'))
                result = subprocess.run(['bash', str(root / 'initmudbjson.sh')],
                                        cwd=tempfile.gettempdir(), env=env,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / 'ip-called').exists(), not bool(first))
                expected = '203.0.113.7' if first else '198.51.100.7'
                self.assertIn(expected, (root / 'userapiconfig.py').read_text())
                argv = json.loads((root / 'created.json').read_text())
                self.assertEqual(argv[argv.index('-p') + 1], '65535')


class CliTests(unittest.TestCase):
    def test_cli_version_matches_current_fork(self):
        for module in ('server', 'local'):
            result = subprocess.run([sys.executable, str(ROOT / 'shadowsocks' / (module + '.py')),
                                     '--version'], cwd=tempfile.gettempdir(),
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            versions = [line for line in result.stdout.splitlines()
                        if line.startswith('ShadowsocksR ')]
            self.assertEqual(versions, ['ShadowsocksR 3.4.0'])

    def test_setup_metadata_matches_source_and_preserves_command_names(self):
        setuptools = types.ModuleType('setuptools')
        setuptools.setup = mock.Mock()
        directory = os.getcwd()
        try:
            os.chdir(str(ROOT))
            with mock.patch.dict(sys.modules, {'setuptools': setuptools}):
                runpy.run_path(str(ROOT / 'setup.py'))
        finally:
            os.chdir(directory)
        metadata = setuptools.setup.call_args.kwargs
        self.assertEqual(metadata['name'], 'shadowsocksr')
        self.assertEqual(metadata['version'], version.VERSION)
        self.assertEqual(metadata['version'], '3.4.0')
        self.assertEqual(metadata['url'], 'https://github.com/smithwhere/shadowsocksr')
        self.assertEqual(metadata['license'], 'Apache-2.0')
        self.assertIn('sslocal = shadowsocks.local:main', metadata['entry_points'])
        self.assertIn('ssserver = shadowsocks.server:main', metadata['entry_points'])


if __name__ == '__main__':
    unittest.main()
