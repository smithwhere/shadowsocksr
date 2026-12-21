#!/usr/bin/python
# -*- coding: utf-8 -*-
#
# Copyright 2015 clowwindy
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from __future__ import absolute_import, division, print_function, \
    with_statement

import errno
import traceback
import socket
import logging
import json
import collections

from shadowsocks import common, eventloop, tcprelay, udprelay, asyncdns, shell


BUF_SIZE = 1506
STAT_SEND_LIMIT = 50

try:
    _integer_types = (int, long)
    _string_types = (basestring,)
except NameError:
    _integer_types = (int,)
    _string_types = (str, bytes)


def _server_port(value):
    if isinstance(value, bool) or not isinstance(value, _integer_types + _string_types):
        raise ValueError('server_port must be an integer in the range 1..65535')
    if isinstance(value, _string_types):
        value = common.to_str(value).strip()
        if not value.isdigit():
            raise ValueError('server_port must be an integer in the range 1..65535')
    port = int(value)
    if not 0 < port < 65536:
        raise ValueError('server_port must be in the range 1..65535')
    return port


class Manager(object):

    def __init__(self, config):
        self._config = config.copy()
        self._relays = {}  # (tcprelay, udprelay)
        self._loop = None
        self._dns_resolver = None
        self._control_socket = None
        self._closed = False
        self._statistics = collections.defaultdict(int)
        self._control_client_addr = None
        try:
            # Only create and bind sockets here. A daemon fork must happen
            # before any poller is created or event-loop registration occurs.
            self._dns_resolver = asyncdns.DNSResolver()
            manager_address = common.to_str(config['manager_address'])
            if ':' in manager_address:
                addr = manager_address.rsplit(':', 1)
                addr = addr[0], int(addr[1])
                addrs = socket.getaddrinfo(addr[0], addr[1])
                if addrs:
                    family = addrs[0][0]
                else:
                    raise ValueError('invalid manager address: %s' % manager_address)
            else:
                addr = manager_address
                family = socket.AF_UNIX
            self._control_socket = socket.socket(family,
                                                 socket.SOCK_DGRAM)
            self._control_socket.bind(addr)
            self._control_socket.setblocking(False)
            port_password = self._config.pop('port_password')
            for port, password in port_password.items():
                a_config = self._config.copy()
                a_config['server_port'] = _server_port(port)
                a_config['password'] = password
                if not self.add_port(a_config):
                    raise RuntimeError('could not start manager listener on port %s' % port)
        except BaseException:
            self.close()
            raise

    def add_port(self, config):
        port = _server_port(config['server_port'])
        config = config.copy()
        config['server_port'] = port
        servers = self._relays.get(port, None)
        if servers:
            logging.error("server already exists at %s:%d" % (config['server'],
                                                              port))
            return False
        logging.info("adding server at %s:%d" % (config['server'], port))
        created = []
        try:
            t = tcprelay.TCPRelay(config, self._dns_resolver, False,
                                 stat_callback=self.stat_callback)
            created.append(t)
            u = udprelay.UDPRelay(config, self._dns_resolver, False,
                                 stat_callback=self.stat_callback)
            created.append(u)
            if self._loop is not None:
                t.add_to_loop(self._loop)
                u.add_to_loop(self._loop)
        except Exception:
            logging.exception('failed to add TCP/UDP listeners on port %d', port)
            for relay in reversed(created):
                self._close_relay(relay)
            return False
        self._relays[port] = (t, u)
        return True

    @staticmethod
    def _close_relay(relay):
        try:
            relay.close(next_tick=False)
        except Exception:
            logging.exception('listener cleanup failed')
            sock = getattr(relay, '_server_socket', None)
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    logging.exception('listener socket cleanup failed')

    def remove_port(self, config):
        port = _server_port(config['server_port'])
        servers = self._relays.get(port, None)
        if servers:
            logging.info("removing server at %s:%d" % (config['server'], port))
            t, u = servers
            self._close_relay(t)
            self._close_relay(u)
            del self._relays[port]
            return True
        else:
            logging.error("server not exist at %s:%d" % (config['server'],
                                                         port))
            return False

    def handle_event(self, sock, fd, event):
        if sock == self._control_socket and event & eventloop.POLL_IN:
            data, self._control_client_addr = sock.recvfrom(BUF_SIZE)
            parsed = self._parse_command(data)
            if parsed is None:
                self._send_control_data(b'error')
                return True
            command, config = parsed
            if command == 'ping':
                self._send_control_data(b'pong')
                return True
            a_config = self._config.copy()
            a_config.update(config)
            try:
                if command == 'add':
                    success = self.add_port(a_config)
                else:
                    success = self.remove_port(a_config)
            except Exception:
                logging.exception('manager command failed')
                success = False
            self._send_control_data(b'ok' if success else b'error')
            return True
        return False

    def _parse_command(self, data):
        # commands:
        # add: {"server_port": 8000, "password": "foobar"}
        # remove: {"server_port": 8000"}
        try:
            parts = common.to_str(data).strip().split(':', 1)
            command = parts[0].strip()
            if command not in ('add', 'remove', 'ping'):
                raise ValueError('unknown manager command: %s' % command)
            config = shell.parse_json_in_str(parts[1]) if len(parts) == 2 else {}
            if not isinstance(config, dict):
                raise ValueError('manager command configuration must be an object')
            if command in ('add', 'remove'):
                if 'server_port' not in config:
                    raise ValueError('manager command requires server_port')
                config['server_port'] = _server_port(config['server_port'])
            return command, config
        except Exception as e:
            logging.error(e)
            return None

    def stat_callback(self, port, data_len):
        self._statistics[port] += data_len

    def handle_periodic(self):
        r = {}
        i = 0

        def send_data(data_dict):
            if data_dict:
                # use compact JSON format (without space)
                data = common.to_bytes(json.dumps(data_dict,
                                                  separators=(',', ':')))
                self._send_control_data(b'stat: ' + data)

        for k, v in self._statistics.items():
            r[k] = v
            i += 1
            # split the data into segments that fit in UDP packets
            if i >= STAT_SEND_LIMIT:
                send_data(r)
                r.clear()
                i = 0
        if len(r) > 0 :
            send_data(r)
        self._statistics.clear()

    def _send_control_data(self, data):
        if self._control_client_addr:
            try:
                self._control_socket.sendto(data, self._control_client_addr)
            except (socket.error, OSError, IOError) as e:
                error_no = eventloop.errno_from_exception(e)
                if error_no in (errno.EAGAIN, errno.EINPROGRESS,
                                errno.EWOULDBLOCK):
                    return
                else:
                    shell.print_exception(e)
                    if self._config['verbose']:
                        traceback.print_exc()

    def run(self):
        if self._closed:
            raise RuntimeError('manager has already been closed')
        try:
            self._loop = eventloop.EventLoop()
            self._dns_resolver.add_to_loop(self._loop)
            self._loop.add(self._control_socket, eventloop.POLL_IN, self)
            self._loop.add_periodic(self.handle_periodic)
            for t, u in self._relays.values():
                t.add_to_loop(self._loop)
                u.add_to_loop(self._loop)
            self._loop.run()
        finally:
            self.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        loop, self._loop = self._loop, None
        if loop is not None:
            loop.stop()
        for t, u in list(self._relays.values()):
            self._close_relay(t)
            self._close_relay(u)
        self._relays.clear()
        if loop is not None:
            try:
                loop.remove_periodic(self.handle_periodic)
            except (KeyError, ValueError):
                pass
            if self._control_socket is not None:
                try:
                    loop.remove(self._control_socket)
                except (KeyError, ValueError, IOError, OSError):
                    pass
        control, self._control_socket = self._control_socket, None
        resolver, self._dns_resolver = self._dns_resolver, None
        for resource in (control, resolver):
            if resource is not None:
                try:
                    resource.close()
                except Exception:
                    logging.exception('manager resource cleanup failed')
        if loop is not None:
            loop._impl.close()


def run(config):
    Manager(config).run()


def test():
    import time
    import threading
    import struct
    from shadowsocks import encrypt

    logging.basicConfig(level=5,
                        format='%(asctime)s %(levelname)-8s %(message)s',
                        datefmt='%Y-%m-%d %H:%M:%S')
    enc = []
    eventloop.TIMEOUT_PRECISION = 1

    def run_server():
        config = shell.get_config(True)
        config = config.copy()
        a_config = {
            'server': '127.0.0.1',
            'local_port': 1081,
            'port_password': {
                '8381': 'foobar1',
                '8382': 'foobar2'
            },
            'method': 'aes-256-cfb',
            'manager_address': '127.0.0.1:6001',
            'timeout': 60,
            'fast_open': False,
            'verbose': 2
        }
        config.update(a_config)
        manager = Manager(config)
        enc.append(manager)
        manager.run()

    t = threading.Thread(target=run_server)
    t.start()
    time.sleep(1)
    manager = enc[0]
    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.connect(('127.0.0.1', 6001))

    # test add and remove
    time.sleep(1)
    cli.send(b'add: {"server_port":7001, "password":"asdfadsfasdf"}')
    time.sleep(1)
    assert 7001 in manager._relays
    data, addr = cli.recvfrom(1506)
    assert b'ok' in data

    cli.send(b'remove: {"server_port":8381}')
    time.sleep(1)
    assert 8381 not in manager._relays
    data, addr = cli.recvfrom(1506)
    assert b'ok' in data
    logging.info('add and remove test passed')

    # test statistics for TCP
    header = common.pack_addr(b'google.com') + struct.pack('>H', 80)
    data = encrypt.encrypt_all(b'asdfadsfasdf', 'aes-256-cfb', 1,
                               header + b'GET /\r\n\r\n')
    tcp_cli = socket.socket()
    tcp_cli.connect(('127.0.0.1', 7001))
    tcp_cli.send(data)
    tcp_cli.recv(4096)
    tcp_cli.close()

    data, addr = cli.recvfrom(1506)
    data = common.to_str(data)
    assert data.startswith('stat: ')
    data = data.split('stat:')[1]
    stats = shell.parse_json_in_str(data)
    assert '7001' in stats
    logging.info('TCP statistics test passed')

    # test statistics for UDP
    header = common.pack_addr(b'127.0.0.1') + struct.pack('>H', 80)
    data = encrypt.encrypt_all(b'foobar2', 'aes-256-cfb', 1,
                               header + b'test')
    udp_cli = socket.socket(type=socket.SOCK_DGRAM)
    udp_cli.sendto(data, ('127.0.0.1', 8382))
    tcp_cli.close()

    data, addr = cli.recvfrom(1506)
    data = common.to_str(data)
    assert data.startswith('stat: ')
    data = data.split('stat:')[1]
    stats = json.loads(data)
    assert '8382' in stats
    logging.info('UDP statistics test passed')

    manager._loop.stop()
    t.join()


if __name__ == '__main__':
    test()
