#!/usr/bin/env python3
"""Translate container settings to normal SSR options, then replace PID 1."""

from __future__ import print_function

import getopt
import os
import socket
import sys
import tempfile


OPTIONS = (
    ('SERVER_ADDR', '-s', '0.0.0.0'),
    ('SERVER_PORT', '-p', '51348'),
    ('PASSWORD', '-k', None),
    ('METHOD', '-m', 'aes-128-ctr'),
    ('PROTOCOL', '-O', 'auth_aes128_md5'),
    ('PROTOCOLPARAM', '-G', '32'),
    ('OBFS', '-o', 'tls1.2_ticket_auth_compatible'),
    ('OBFSPARAM', '-g', ''),
    ('TIMEOUT', '-t', '300'),
)


def server_arguments(arguments, environment, mounted_config='/etc/shadowsocksr/config.json'):
    options, unused = getopt.getopt(
        arguments, 'hd:s:p:k:m:O:o:G:g:c:t:vq',
        ['help', 'fast-open', 'pid-file=', 'log-file=', 'workers=',
         'forbidden-ip=', 'user=', 'manager-address=', 'version'])
    keys = [key for key, value in options]
    if any(key in keys for key in ('-h', '--help', '--version')):
        return list(arguments)
    config_path = environment.get('SSR_CONFIG')
    if not config_path and os.path.isfile(mounted_config):
        config_path = mounted_config
    has_config = '-c' in keys or bool(config_path)
    result = []
    if config_path and '-c' not in keys:
        result.extend(['-c', config_path])
    for variable, option, default in OPTIONS:
        # Explicit CLI options win; environment overrides the configuration
        # file only when that environment variable was actually supplied.
        value = environment.get(variable, None if has_config else default)
        if value is not None and option not in keys:
            result.extend([option, value])
    if not has_config and '-k' not in keys and not environment.get('PASSWORD'):
        raise ValueError('set PASSWORD, mount /etc/shadowsocksr/config.json, or pass -c/-k')
    result.extend(arguments)
    return result


def configure_dns(environment, directory='.'):
    servers = [environment.get(name) for name in ('DNS_ADDR', 'DNS_ADDR_2')]
    servers = [address for address in servers if address]
    if not servers:
        return  # Keep Docker's resolver, including its embedded DNS service.
    for address in servers:
        try:
            socket.inet_pton(socket.AF_INET, address)
        except (OSError, ValueError):
            raise ValueError('DNS_ADDR and DNS_ADDR_2 must be IPv4 addresses')
    fd, temporary = tempfile.mkstemp(prefix='.dns-', dir=directory)
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write(''.join(address + '\n' for address in servers))
        # The existing resolver reads dns.conf in its working directory.
        os.rename(temporary, os.path.join(directory, 'dns.conf'))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main():
    arguments = sys.argv[1:]
    if arguments and not arguments[0].startswith('-'):
        os.execvp(arguments[0], arguments)
    try:
        arguments = server_arguments(arguments, os.environ)
        configure_dns(os.environ)
    except (ValueError, OSError, getopt.GetoptError) as error:
        print('container configuration: %s' % error, file=sys.stderr)
        return 2
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          'shadowsocks', 'server.py')
    os.execv(sys.executable, [sys.executable, script] + arguments)


if __name__ == '__main__':
    sys.exit(main())
