#!/usr/bin/env python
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

import sys
import os
import logging
import signal
import socket
import errno

if __name__ == '__main__':
    import inspect
    file_path = os.path.dirname(os.path.realpath(inspect.getfile(inspect.currentframe())))
    sys.path.insert(0, os.path.join(file_path, '../'))

from shadowsocks import shell, daemon, eventloop, tcprelay, udprelay, \
    asyncdns, manager, common


def _close_resources(resources):
    for resource in resources:
        if resource is not None:
            try:
                resource.close()
            except Exception as e:
                shell.print_exception(e)


def _covers_ipv4(relay, ipv6_address, ipv4_address):
    """Only skip a second bind when the real IPv6 socket also accepts IPv4."""
    if ipv6_address != '::' or common.is_ip(ipv4_address) != socket.AF_INET:
        return False
    try:
        sock = relay._server_socket
        return sock.family == socket.AF_INET6 and \
            sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 0
    except (AttributeError, OSError, socket.error):
        return False


def _create_servers(config, dns_resolver, tcp_servers, udp_servers):
    stat_counter = None if int(config['workers']) > 1 else {}
    config_password = config.get('password', 'm')
    for port, password_obfs in config['port_password'].items():
        a_config = config.copy()
        del a_config['port_password']
        a_config['server_port'] = int(port)
        if isinstance(password_obfs, list):
            a_config['password'] = password_obfs[0]
            a_config['obfs'] = common.to_str(password_obfs[1])
            if len(password_obfs) > 2:
                a_config['protocol'] = common.to_str(password_obfs[2])
        elif isinstance(password_obfs, dict):
            a_config['password'] = password_obfs.get('password', config_password)
            for name in ('method', 'protocol', 'protocol_param', 'obfs',
                         'obfs_param', 'out_bind', 'out_bindv6'):
                a_config[name] = common.to_str(password_obfs.get(name, config.get(name, '')))
        else:
            a_config['password'] = password_obfs
        logging.info('server start with protocol[%s] method[%s] obfs[%s]',
                     a_config.get('protocol', 'origin'), a_config['method'],
                     a_config.get('obfs', 'plain'))

        ipv6 = common.to_str(a_config.get('server_ipv6') or '')
        if ipv6.startswith('[') and ipv6.endswith(']'):
            ipv6 = ipv6[1:-1]
        ipv4 = common.to_str(a_config['server'])
        tcp_covered = udp_covered = False
        if ipv6:
            v6_config = a_config.copy()
            v6_config['server'] = ipv6
            v6_config['server_ipv6'] = ipv6
            logging.info('starting server at [%s]:%d', ipv6, int(port))
            tcp_count, udp_count = len(tcp_servers), len(udp_servers)
            try:
                tcp = tcprelay.TCPRelay(v6_config, dns_resolver, False, stat_counter=stat_counter)
                tcp_servers.append(tcp)
                udp = udprelay.UDPRelay(v6_config, dns_resolver, False, stat_counter=stat_counter)
                udp_servers.append(udp)
                tcp_covered = ipv4 == ipv6 or _covers_ipv4(tcp, ipv6, ipv4)
                udp_covered = ipv4 == ipv6 or _covers_ipv4(udp, ipv6, ipv4)
            except (OSError, socket.error) as error:
                unavailable = (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT,
                               errno.EADDRNOTAVAIL)
                if ipv6 != '::' or common.is_ip(ipv4) != socket.AF_INET or \
                        getattr(error, 'errno', None) not in unavailable:
                    raise
                # The shipped wildcard config can run on IPv4-only hosts.
                # A port conflict or an explicit IPv6 address is still fatal.
                _close_resources(tcp_servers[tcp_count:] + udp_servers[udp_count:])
                del tcp_servers[tcp_count:]
                del udp_servers[udp_count:]
                logging.warning('IPv6 wildcard unavailable (%s); using IPv4 %s', error, ipv4)

        a_config['server'] = ipv4
        if not tcp_covered or not udp_covered:
            logging.info('starting server at %s:%d', ipv4, int(port))
        if not tcp_covered:
            tcp_servers.append(tcprelay.TCPRelay(a_config, dns_resolver, False,
                                                 stat_counter=stat_counter))
        if not udp_covered:
            udp_servers.append(udprelay.UDPRelay(a_config, dns_resolver, False,
                                                 stat_counter=stat_counter))


def main():
    shell.check_python()
    config = shell.get_config(False)
    shell.log_shadowsocks_version()
    daemon_config = daemon.prepare_daemon(config)

    try:
        import resource
        logging.info('current process RLIMIT_NOFILE resource: soft %d hard %d',
                     *resource.getrlimit(resource.RLIMIT_NOFILE))
    except ImportError:
        pass

    if not config['port_password']:
        config['port_password'] = {}
        server_port = config['server_port']
        if isinstance(server_port, list):
            for port in server_port:
                config['port_password'][port] = config['password']
        else:
            config['port_password'][str(server_port)] = config['password']

    if not config.get('dns_ipv6', False):
        asyncdns.IPV6_CONNECTION_SUPPORT = False

    if config.get('manager_address', 0):
        manager_server = None
        try:
            # Bind every socket before the daemon's parent can report success.
            # Manager creates its poller in run(), after the fork, so closing
            # the parent's socket copies cannot unregister the child's fds.
            manager_server = manager.Manager(config)
            daemon.daemon_exec(daemon_config)
            logging.info('entering manager mode')
            manager_server.run()
        except Exception as e:
            shell.print_exception(e)
            sys.exit(1)
        finally:
            if manager_server is not None:
                manager_server.close()
        return

    tcp_servers = []
    udp_servers = []
    dns_resolver = None
    try:
        dns_resolver = asyncdns.DNSResolver()
        # Every explicitly configured address/port requires both transports.
        # An exception leaves all constructed relays in these lists for rollback.
        _create_servers(config, dns_resolver, tcp_servers, udp_servers)
        daemon.daemon_exec(daemon_config)

        def run_server():
            loop = eventloop.EventLoop()
            dns_resolver.add_to_loop(loop)
            for relay in tcp_servers + udp_servers:
                relay.add_to_loop(loop)

            def child_handler(signum, _):
                logging.warning('received termination signal, shutting down..')
                loop.stop()
            signal.signal(getattr(signal, 'SIGQUIT', signal.SIGTERM), child_handler)
            signal.signal(signal.SIGTERM, child_handler)

            def int_handler(signum, _):
                sys.exit(1)
            signal.signal(signal.SIGINT, int_handler)

            daemon.set_user(config.get('user', None))
            loop.run()

        if int(config['workers']) > 1 and os.name == 'posix':
            children = []
            is_child = False
            for unused in range(int(config['workers'])):
                pid = os.fork()
                if pid == 0:
                    logging.info('worker started')
                    is_child = True
                    run_server()
                    break
                children.append(pid)
            if not is_child:
                def handler(signum, _):
                    for pid in children:
                        try:
                            os.kill(pid, signum)
                            os.waitpid(pid, 0)
                        except OSError:
                            pass
                    sys.exit(0)
                signal.signal(signal.SIGTERM, handler)
                signal.signal(signal.SIGQUIT, handler)
                signal.signal(signal.SIGINT, handler)

                # Children own copies of the sockets; close the master's copies.
                _close_resources(tcp_servers + udp_servers + [dns_resolver])
                tcp_servers[:] = []
                udp_servers[:] = []
                dns_resolver = None
                failed = False
                for child in children:
                    unused, status = os.waitpid(child, 0)
                    failed = failed or not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0
                if failed:
                    sys.exit(1)
        else:
            if int(config['workers']) > 1:
                logging.warning('worker is only available on Unix/Linux')
            run_server()
    except Exception as e:
        shell.print_exception(e)
        sys.exit(1)
    finally:
        _close_resources(tcp_servers + udp_servers + [dns_resolver])


if __name__ == '__main__':
    main()
