# -*- coding: utf-8 -*-
"""Manager startup checks using substitutes and an isolated loopback fork."""

from __future__ import with_statement

import errno
import os
import select
import shutil
import signal
import socket
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from shadowsocks import manager, server


class Namespace(object):
    def __init__(self, **values):
        self.__dict__.update(values)


def configuration():
    return dict(server='127.0.0.1', server_port=18388, password=b'test',
                port_password={'18388': b'test'}, manager_address='127.0.0.1:6001',
                method='none', protocol='origin', protocol_param='', obfs='plain',
                obfs_param='', workers=1, timeout=60, udp_timeout=60,
                udp_cache=64, fast_open=False, daemon='start', verbose=0)


class ManagerDaemonTest(unittest.TestCase):
    def setUp(self):
        self.saved = []
        self.directory = tempfile.mkdtemp(prefix='ssr-manager-daemon-')
        self.events = []
        self.relays = []
        self.resolver = None
        self.control = None

    def patch(self, obj, name, value):
        self.saved.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    def tearDown(self):
        for obj, name, value in reversed(self.saved):
            setattr(obj, name, value)
        shutil.rmtree(self.directory)

    def setup_main(self, config):
        self.patch(server.shell, 'get_config', lambda local: config)
        self.patch(server.shell, 'log_shadowsocks_version', lambda: None)
        self.patch(server.daemon, 'prepare_daemon', lambda value: value)

    def setup_substitutes(self, config=None, bind_error=None,
                          udp_failure=None, loop_error=None, resolver_error=None):
        testcase = self
        config = config or configuration()
        self.setup_main(config)

        class Loop(object):
            def __init__(self):
                testcase.events.append('loop-create')
                self.periodic = []
                self._impl = Namespace(close=lambda: testcase.events.append('poller-close'))

            def add(self, sock, mode, handler):
                testcase.events.append('control-add')

            def add_periodic(self, callback):
                self.periodic.append(callback)

            def remove(self, sock):
                pass

            def remove_periodic(self, callback):
                self.periodic.remove(callback)

            def run(self):
                testcase.events.append('loop-run')
                if loop_error is not None:
                    raise loop_error

            def stop(self):
                testcase.events.append('loop-stop')

        class Resolver(object):
            def __init__(self):
                testcase.events.append('dns-create')
                testcase.resolver = self
                self.closes = 0

            def add_to_loop(self, loop):
                testcase.events.append('dns-add')
                if resolver_error is not None:
                    raise resolver_error

            def close(self):
                self.closes += 1

        class Control(object):
            def __init__(self, *args):
                testcase.events.append('control-create')
                testcase.control = self
                self.closes = 0

            def bind(self, address):
                testcase.events.append('control-bind')
                if bind_error is not None:
                    raise bind_error

            def setblocking(self, enabled):
                pass

            def close(self):
                self.closes += 1

        class Relay(object):
            def __init__(self, transport, config):
                self.transport = transport
                self.closes = 0
                self.port = config['server_port']
                testcase.relays.append(self)

            def add_to_loop(self, loop):
                testcase.events.append(self.transport + '-add')

            def close(self, next_tick=False):
                self.closes += 1

        udp_calls = []

        def tcp_factory(config, *args, **kwargs):
            self.events.append('tcp-create')
            return Relay('tcp', config)

        def udp_factory(config, *args, **kwargs):
            self.events.append('udp-create')
            udp_calls.append(config['server_port'])
            if udp_failure is not None and len(udp_calls) == udp_failure:
                raise OSError(errno.EADDRINUSE, 'simulated UDP bind failure')
            return Relay('udp', config)

        self.patch(manager.eventloop, 'EventLoop', Loop)
        self.patch(manager.asyncdns, 'DNSResolver', Resolver)
        self.patch(manager.socket, 'socket', Control)
        self.patch(manager.socket, 'getaddrinfo', lambda *args: [(socket.AF_INET, 0, 0, '', ())])
        self.patch(manager.tcprelay, 'TCPRelay', tcp_factory)
        self.patch(manager.udprelay, 'UDPRelay', udp_factory)
        self.patch(server.daemon, 'daemon_exec', lambda value: self.events.append('daemon'))
        return config

    def test_all_binds_precede_daemon_and_poller_follows_daemon(self):
        self.setup_substitutes()
        server.main()
        self.assertTrue(self.events.index('control-bind') < self.events.index('daemon'))
        self.assertTrue(self.events.index('udp-create') < self.events.index('daemon'))
        self.assertTrue(self.events.index('daemon') < self.events.index('loop-create'))
        self.assertTrue(self.events.index('daemon') < self.events.index('tcp-add'))
        self.assertEqual(self.events.count('loop-run'), 1)
        self.assertTrue(all(relay.closes == 1 for relay in self.relays))
        self.assertEqual(self.control.closes, 1)
        self.assertEqual(self.resolver.closes, 1)

    def test_control_bind_failure_does_not_daemonize_and_closes_resolver(self):
        self.setup_substitutes(bind_error=OSError(errno.EADDRINUSE, 'control occupied'))
        self.assertRaises(SystemExit, server.main)
        self.assertFalse('daemon' in self.events)
        self.assertFalse('loop-create' in self.events)
        self.assertEqual(self.control.closes, 1)
        self.assertEqual(self.resolver.closes, 1)

    def test_later_udp_bind_failure_rolls_back_every_initial_listener(self):
        config = configuration()
        config['port_password']['18389'] = b'other'
        self.setup_substitutes(config=config, udp_failure=2)
        self.assertRaises(SystemExit, server.main)
        self.assertFalse('daemon' in self.events)
        self.assertEqual(len(self.relays), 3)
        self.assertTrue(all(relay.closes == 1 for relay in self.relays))
        self.assertEqual(self.control.closes, 1)
        self.assertEqual(self.resolver.closes, 1)

    def test_daemon_failure_closes_staged_listeners_without_creating_loop(self):
        self.setup_substitutes()

        def fail_daemon(config):
            self.events.append('daemon')
            raise OSError('simulated fork failure')

        self.patch(server.daemon, 'daemon_exec', fail_daemon)
        self.assertRaises(SystemExit, server.main)
        self.assertEqual(len(self.relays), 2)
        self.assertTrue(all(relay.closes == 1 for relay in self.relays))
        self.assertFalse('loop-create' in self.events)
        self.assertEqual(self.control.closes, 1)
        self.assertEqual(self.resolver.closes, 1)

    def test_loop_registration_failure_closes_staged_resources(self):
        self.setup_substitutes(resolver_error=RuntimeError('simulated registration failure'))
        self.assertRaises(SystemExit, server.main)
        self.assertTrue(all(relay.closes == 1 for relay in self.relays))
        self.assertEqual(len(self.relays), 2)
        self.assertEqual(self.control.closes, 1)
        self.assertEqual(self.resolver.closes, 1)

    def test_repeated_close_before_run_is_safe(self):
        config = self.setup_substitutes()
        instance = manager.Manager(config)
        instance.close()
        instance.close()
        self.assertFalse('loop-create' in self.events)
        self.assertTrue(all(relay.closes == 1 for relay in self.relays))
        self.assertEqual(self.control.closes, 1)
        self.assertEqual(self.resolver.closes, 1)

    def test_dynamic_add_registers_with_the_running_loop(self):
        config = self.setup_substitutes()
        instance = manager.Manager(config)
        instance._loop = manager.eventloop.EventLoop()
        try:
            added = config.copy()
            added['server_port'] = 18389
            self.assertEqual(instance.add_port(added), True)
            self.assertEqual(self.events.count('tcp-add'), 1)
            self.assertEqual(self.events.count('udp-add'), 1)
        finally:
            instance.close()

    def test_real_control_bind_conflict_is_nonzero_before_any_fork(self):
        occupied = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        occupied.bind(('127.0.0.1', 0))
        config = configuration()
        config['manager_address'] = '127.0.0.1:%d' % occupied.getsockname()[1]
        self.setup_main(config)
        forks = []
        opened = []
        socket_factory = socket.socket

        def track_socket(*args, **kwargs):
            sock = socket_factory(*args, **kwargs)
            opened.append(sock)
            return sock

        self.patch(server.daemon, 'daemon_exec', lambda value: forks.append(True))
        self.patch(manager.socket, 'socket', track_socket)
        try:
            try:
                server.main()
            except SystemExit as error:
                self.assertEqual(error.code, 1)
            else:
                self.fail('occupied manager address did not fail startup')
            self.assertEqual(forks, [])
            self.assertTrue(opened)
            self.assertTrue(all(sock.fileno() == -1 for sock in opened))
        finally:
            occupied.close()
            for sock in opened:
                sock.close()

    def test_forked_child_keeps_control_listener_after_parent_cleanup(self):
        if not hasattr(os, 'fork'):
            return
        config = configuration()
        config['manager_address'] = '127.0.0.1:0'
        reserve = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
        reserve.close()
        config['server_port'] = port
        config['port_password'] = {str(port): b'test'}
        self.setup_main(config)
        parent_pid = os.getpid()
        child_pids = []
        pipe_read, pipe_write = os.pipe()
        manager_class = manager.Manager

        def manager_factory(value):
            instance = manager_class(value)
            os.write(pipe_write, ('%d\n' % instance._control_socket.getsockname()[1]).encode('ascii'))
            send = instance._send_control_data

            def stop_after_ping(data):
                send(data)
                if data == b'pong':
                    instance._loop.stop()

            instance._send_control_data = stop_after_ping
            return instance

        def fork_only(value):
            pid = os.fork()
            if pid:
                child_pids.append(pid)
                raise SystemExit(0)
            signal.alarm(4)
            os.close(pipe_read)

        self.patch(manager, 'Manager', manager_factory)
        self.patch(server.daemon, 'daemon_exec', fork_only)
        client = None
        try:
            try:
                server.main()
            except SystemExit as error:
                if os.getpid() != parent_pid:
                    os._exit(error.code or 0)
                self.assertEqual(error.code, 0)
            except BaseException:
                if os.getpid() != parent_pid:
                    os._exit(2)
                raise
            if os.getpid() != parent_pid:
                os._exit(0)
            os.close(pipe_write)
            pipe_write = None
            readable, unused, unused2 = select.select([pipe_read], [], [], 2)
            self.assertTrue(readable, 'child did not publish its control address')
            control_port = int(os.read(pipe_read, 64).strip())
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(2)
            client.sendto(b'ping', ('127.0.0.1', control_port))
            response, address = client.recvfrom(32)
            self.assertEqual(response, b'pong')
            pid, status = os.waitpid(child_pids[0], 0)
            child_pids[:] = []
            self.assertTrue(os.WIFEXITED(status))
            self.assertEqual(os.WEXITSTATUS(status), 0)
        finally:
            if client is not None:
                client.close()
            os.close(pipe_read)
            if pipe_write is not None:
                os.close(pipe_write)
            for pid in child_pids:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
                os.waitpid(pid, 0)


if __name__ == '__main__':
    unittest.main()
