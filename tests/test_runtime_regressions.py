"""Network runtime regressions using controlled writes and loopback sockets."""
from __future__ import absolute_import, division, print_function, with_statement

import errno
import gc
import os
import select
import socket
import struct
import sys
import unittest
import weakref

if __name__ == '__main__':
    tests_dir = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.dirname(tests_dir))

from shadowsocks import asyncdns, common, eventloop, lru_cache, tcprelay, udprelay


class ReplaceAttribute(object):
    """Small patch helper that also works with Python 2.6's unittest."""
    def __init__(self, obj, name, value):
        self.obj, self.name, self.value = obj, name, value

    def __enter__(self):
        self.original = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self.value)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        setattr(self.obj, self.name, self.original)


class Record(object):
    def __init__(self, **values):
        self.__dict__.update(values)


class ControlledSocket(object):
    family = socket.AF_INET

    def __init__(self, writes=None):
        self.writes = list(writes or [])
        self.reads = []
        self.sent = b''
        self.close_count = 0

    def send(self, data):
        result = self.writes.pop(0) if self.writes else len(data)
        if isinstance(result, Exception):
            raise result
        self.sent += data[:result]
        return result

    def recv(self, length):
        return self.reads.pop(0)

    def getsockname(self):
        return ('127.0.0.1', 1080)

    def fileno(self):
        return getattr(self, 'fd', 99)

    def close(self):
        self.close_count += 1


class ResolverRecorder(object):
    def __init__(self):
        self.requests = []

    def resolve(self, hostname, callback):
        self.requests.append((hostname, callback))

    def remove_callback(self, callback):
        pass


class PassThroughAdapter(object):
    def __init__(self):
        self.obfs = Record(server_info=Record(head_len=0))

    def client_pre_encrypt(self, data):
        return data

    def client_encode(self, data):
        return data

    def encrypt(self, data):
        return data


class RuntimeTestCase(unittest.TestCase):
    def make_handler(self, sock=None):
        handler = tcprelay.TCPRelayHandler.__new__(tcprelay.TCPRelayHandler)
        handler._local_sock = ControlledSocket()
        handler._remote_sock = sock or ControlledSocket()
        handler._remote_udp = False
        handler._is_local = False
        handler._encrypt_correct = True
        handler._user = None
        handler._user_id = 1
        handler._stage = tcprelay.STAGE_STREAM
        handler._client_address = ('127.0.0.1', 12345)
        handler._data_to_write_to_local = []
        handler._data_to_write_to_remote = []
        handler._socks_buffer = b''
        handler._activity_bytes = []
        handler._update_activity = handler._activity_bytes.append
        handler._update_stream = lambda *args: None
        handler._config = {'verbose': False, 'fast_open': False}
        handler._server = Record(upload=0, download=0, server_users={})

        def add_upload(user, count):
            handler._server.upload += count

        def add_download(user, count):
            handler._server.download += count

        def destroy():
            handler._stage = tcprelay.STAGE_DESTROYED

        handler._server.add_transfer_u = add_upload
        handler._server.add_transfer_d = add_download
        handler.destroy = destroy
        return handler

    def make_socks_handler(self):
        handler = self.make_handler()
        handler._is_local = True
        handler._stage = tcprelay.STAGE_INIT
        handler._overhead = 0
        handler._recv_buffer_size = tcprelay.BUF_SIZE
        handler._chosen_server = ('127.0.0.1', 8388)
        handler._dns_resolver = ResolverRecorder()
        handler._obfs = PassThroughAdapter()
        handler._protocol = PassThroughAdapter()
        handler._encryptor = PassThroughAdapter()
        handler.speed_tester_u = tcprelay.SpeedTester()
        handler._server.speed_tester_u = lambda uid: tcprelay.SpeedTester()
        return handler

    def feed_socks(self, handler, data):
        handler._local_sock.reads.append(data)
        handler._on_local_read()


class SocksFramingTest(RuntimeTestCase):
    def test_fast_open_flushes_payload_buffer_when_dns_resolves(self):
        handler = self.make_socks_handler()
        handler._stage = tcprelay.STAGE_DNS
        handler._config['fast_open'] = True
        handler._data_to_write_to_remote = [b'initial payload']
        handler._remote_sock = None
        handler._remote_sock_fd = None
        handler._fastopen_connected = False
        handler._loop = Record(add=lambda *args: None)
        handler._remote_address = (b'example.test', 443)
        handler._protocol = PassThroughAdapter()
        handler._obfs = PassThroughAdapter()
        handler._encryptor = PassThroughAdapter()
        remote = ControlledSocket()
        remote.sendto = lambda data, flags, address: (setattr(remote, 'sent',
                                                               remote.sent + data)
                                                      or len(data))
        def create_remote(address, port):
            handler._remote_sock = remote
            return remote
        handler._create_remote_socket = create_remote

        handler._handle_dns_resolved((b'example.test', b'203.0.113.7'), None)

        self.assertIs(handler._remote_sock, remote)
        self.assertEqual(remote.sent, b'initial payload')
        self.assertEqual(handler._data_to_write_to_remote, [])

    def test_greeting_waits_for_all_advertised_methods(self):
        handler = self.make_socks_handler()
        for fragment in (b'\x05', b'\x02', b'\x02'):
            self.feed_socks(handler, fragment)
            self.assertEqual(handler._stage, tcprelay.STAGE_INIT)
            self.assertEqual(handler._local_sock.sent, b'')
        self.feed_socks(handler, b'\x00')
        self.assertEqual(handler._stage, tcprelay.STAGE_ADDR)
        self.assertEqual(handler._local_sock.sent, b'\x05\x00')

    def test_requests_wait_at_every_ipv4_ipv6_and_hostname_boundary(self):
        addresses = [b'\x01\x7f\x00\x00\x01',
                     b'\x04' + struct.pack('!8H', 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                     b'\x03\x0cunit.example']
        for address in addresses:
            request = b'\x05\x01\x00' + address + struct.pack('!H', 443)
            for split in range(1, len(request)):
                handler = self.make_socks_handler()
                self.feed_socks(handler, b'\x05\x01\x00')
                self.feed_socks(handler, request[:split])
                self.assertEqual(handler._stage, tcprelay.STAGE_ADDR,
                                 'request split at %d of %r' % (split, request))
                self.assertEqual(handler._dns_resolver.requests, [])
                self.feed_socks(handler, request[split:] + b'payload')
                self.assertEqual(handler._stage, tcprelay.STAGE_DNS)
                self.assertEqual(b''.join(handler._data_to_write_to_remote),
                                 request[3:] + b'payload')
                self.assertEqual(len(handler._dns_resolver.requests), 1)

    def test_coalesced_greeting_request_and_payload_are_retained(self):
        handler = self.make_socks_handler()
        request = b'\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb'
        self.feed_socks(handler, b'\x05\x01\x00' + request + b'first payload')
        self.assertEqual(handler._stage, tcprelay.STAGE_DNS)
        self.assertEqual(b''.join(handler._data_to_write_to_remote),
                         request[3:] + b'first payload')
        self.assertEqual(handler._local_sock.sent[:2], b'\x05\x00')
        self.assertEqual(len(handler._local_sock.sent), 12)

    def test_coalesced_replies_keep_order_when_greeting_is_short_written(self):
        handler = self.make_socks_handler()
        handler._local_sock.writes = [1]
        request = b'\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb'
        self.feed_socks(handler, b'\x05\x01\x00' + request)
        self.assertEqual(handler._stage, tcprelay.STAGE_DNS)
        self.assertEqual(handler._local_sock.sent, b'\x05')
        handler._on_local_write()
        self.assertEqual(handler._local_sock.sent,
                         b'\x05\x00\x05\x00\x00\x01\x00\x00\x00\x00\x10\x10')

    def test_fragmented_greeting_and_udp_associate_over_loopback(self):
        config = {'server': '127.0.0.1', 'server_port': 9,
                  'local_address': '127.0.0.1', 'local_port': 0,
                  'password': 'runtime-test-only', 'method': 'table',
                  'protocol': 'origin', 'protocol_param': '',
                  'obfs': 'plain', 'obfs_param': '', 'timeout': 5,
                  'fast_open': False, 'verbose': False}
        loop = eventloop.EventLoop()
        relay = tcprelay.TCPRelay(config, ResolverRecorder(), True)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            relay.add_to_loop(loop)
            client.settimeout(2)
            client.connect(relay._server_socket.getsockname())
            relay.handle_event(relay._server_socket,
                               relay._server_socket.fileno(), eventloop.POLL_IN)
            handler = list(relay._fd_to_handlers.values())[0]

            def send_fragment(data):
                client.sendall(data)
                ready = select.select([handler._local_sock], [], [], 2)[0]
                self.assertTrue(ready)
                handler._on_local_read()

            send_fragment(b'\x05')
            self.assertEqual(handler._stage, tcprelay.STAGE_INIT)
            send_fragment(b'\x01\x00')
            self.assertEqual(client.recv(2), b'\x05\x00')
            request = b'\x05\x03\x00\x01\x7f\x00\x00\x01\x30\x39'
            for index in range(len(request)):
                send_fragment(request[index:index + 1])
                expected = tcprelay.STAGE_ADDR
                if index == len(request) - 1:
                    expected = tcprelay.STAGE_UDP_ASSOC
                self.assertEqual(handler._stage, expected)
            response = client.recv(10)
            self.assertEqual(response[:4], b'\x05\x00\x00\x01')
            self.assertEqual(len(response), 10)
        finally:
            client.close()
            relay.close()


class UploadAccountingTest(RuntimeTestCase):
    def test_short_writes_and_retry_charge_only_written_bytes(self):
        sock = ControlledSocket([2, socket.error(errno.EAGAIN, 'try again'), 4])
        handler = self.make_handler(sock)
        handler._write_to_sock(b'abcdef', sock)
        self.assertEqual(handler._server.upload, 2)
        self.assertEqual(handler._data_to_write_to_remote, [b'cdef'])
        handler._on_remote_write()
        self.assertEqual(handler._server.upload, 2)
        self.assertEqual(handler._data_to_write_to_remote, [b'cdef'])
        handler._on_remote_write()
        self.assertEqual(sock.sent, b'abcdef')
        self.assertEqual(handler._server.upload, 6)
        self.assertEqual(sum(handler._activity_bytes), 6)
        self.assertEqual(handler._data_to_write_to_remote, [])

    def test_eagain_before_any_write_does_not_charge(self):
        sock = ControlledSocket([socket.error(errno.EAGAIN, 'try again')])
        handler = self.make_handler(sock)
        handler._write_to_sock(b'abcdef', sock)
        self.assertEqual(handler._server.upload, 0)
        self.assertEqual(handler._data_to_write_to_remote, [b'abcdef'])

    def test_zero_byte_send_does_not_charge(self):
        sock = ControlledSocket([0])
        handler = self.make_handler(sock)
        handler._write_to_sock(b'abcdef', sock)
        self.assertEqual(handler._server.upload, 0)
        self.assertEqual(handler._data_to_write_to_remote, [b'abcdef'])

    def test_failed_write_does_not_charge_or_queue(self):
        sock = ControlledSocket([socket.error(errno.EPIPE, 'closed')])
        handler = self.make_handler(sock)
        self.assertEqual(handler._write_to_sock(b'abcdef', sock), False)
        self.assertEqual(handler._server.upload, 0)
        self.assertEqual(handler._stage, tcprelay.STAGE_DESTROYED)
        self.assertEqual(handler._data_to_write_to_remote, [])

    def test_successful_write_keeps_normal_accounting(self):
        handler = self.make_handler()
        handler._write_to_sock(b'abcdef', handler._remote_sock)
        self.assertEqual(handler._server.upload, 6)
        self.assertEqual(sum(handler._activity_bytes), 6)


class UserSpeedLimitTest(RuntimeTestCase):
    def make_relay(self):
        relay = tcprelay.TCPRelay.__new__(tcprelay.TCPRelay)
        relay._config = {'speed_limit_per_user': 0}
        relay.server_users = {}
        relay.server_users_cfg = {}
        relay._speed_tester_u = {}
        relay._speed_tester_d = {}
        relay.mu = True
        return relay

    def test_packed_and_integer_uids_share_configured_testers(self):
        relay = self.make_relay()
        uid = struct.pack('<I', 7)
        relay.add_user(uid, {'password': 'test-only', 'speed_limit_per_user': 1})
        for accessor in (relay.speed_tester_u, relay.speed_tester_d):
            configured = accessor(7)
            self.assertEqual(configured.max_speed, 1024)
            self.assertTrue(accessor(uid) is configured)
        self.assertEqual(len(relay._speed_tester_u), 1)
        self.assertEqual(len(relay._speed_tester_d), 1)

    def test_user_limit_updates_keep_the_existing_counter(self):
        relay = self.make_relay()
        uid = struct.pack('<I', 7)
        relay.add_user(uid, {'password': 'test-only', 'speed_limit_per_user': 1})
        tester = relay.speed_tester_u(7)
        tester.add(512)
        relay.add_user(uid, {'password': 'test-only', 'speed_limit_per_user': 2})
        self.assertTrue(relay.speed_tester_u(7) is tester)
        self.assertEqual(tester.max_speed, 2048)
        self.assertEqual(tester.sum_len, 512)
        relay.update_limit(uid, 3)
        self.assertEqual(tester.max_speed, 3072)

    def test_unspecified_user_limit_inherits_relay_but_explicit_zero_does_not(self):
        relay = self.make_relay()
        relay._config['speed_limit_per_user'] = 4
        uid = struct.pack('<I', 7)
        relay.add_user(uid, {'password': 'test-only'})
        self.assertEqual(relay.speed_tester_u(7).max_speed, 4096)
        self.assertEqual(relay.speed_tester_d(7).max_speed, 4096)
        relay.add_user(uid, {'password': 'test-only', 'speed_limit_per_user': 0})
        self.assertEqual(relay.speed_tester_u(7).max_speed, 0)
        self.assertEqual(relay.speed_tester_d(7).max_speed, 0)

    def test_removed_user_still_destroys_existing_handler(self):
        relay = self.make_relay()
        uid = struct.pack('<I', 7)
        relay.add_user(uid, {'password': 'test-only'})
        handler = self.make_handler()
        handler._server = relay
        handler._user = uid
        relay.del_user(uid)
        self.assertTrue(handler.handle_event(None, -99, 0))
        self.assertEqual(handler._stage, tcprelay.STAGE_DESTROYED)

    def test_static_tcp_and_udp_user_passwords_can_contain_colons(self):
        uid = struct.pack('<I', 7)
        for relay_class in (tcprelay.TCPRelay, udprelay.UDPRelay):
            relay = relay_class.__new__(relay_class)
            relay._config = {'protocol_param': '64#7:test:password'}
            relay.mu = False
            relay.server_users = {}
            relay.server_users_cfg = {}
            relay._speed_tester_u = {}
            relay._speed_tester_d = {}
            relay._update_users(None, None)
            self.assertEqual(relay.server_users[uid], b'test:password')

    def test_udp_constructor_loads_static_users_for_multiuser_protocols(self):
        config = {'server': '127.0.0.1', 'server_port': 0,
                  'password': 'runtime-test-only', 'method': 'table',
                  'protocol_param': '64#7:test:password', 'timeout': 5,
                  'udp_timeout': 5, 'udp_cache': 16, 'verbose': False}
        for protocol in ('auth_aes128_md5', 'auth_aes128_sha1',
                         'auth_chain_a', 'auth_chain_b'):
            for name in (protocol, common.to_bytes(protocol)):
                config['protocol'] = name
                relay = udprelay.UDPRelay(config, ResolverRecorder(), False)
                try:
                    uid = struct.pack('<I', 7)
                    self.assertEqual(relay.server_users, {uid: b'test:password'})
                    self.assertTrue(relay._protocol.get_server_info().users is relay.server_users)
                finally:
                    relay.close()

    def test_tcp_constructor_loads_static_users_for_auth_chain_variants(self):
        config = relay_config()
        config['protocol_param'] = '64#7:test:password'
        for protocol in ('auth_chain_a', 'auth_chain_b'):
            for name in (protocol, common.to_bytes(protocol)):
                config['protocol'] = name
                relay = tcprelay.TCPRelay(config, ResolverRecorder(), False)
                try:
                    uid = struct.pack('<I', 7)
                    self.assertEqual(relay.server_users, {uid: b'test:password'})
                    self.assertTrue(relay.mu)
                finally:
                    relay.close()


class LocalDNSResolver(asyncdns.DNSResolver):
    def __init__(self):
        self.requests = []
        asyncdns.DNSResolver.__init__(self)

    def _parse_resolv(self):
        self._servers = [('127.0.0.1', 53)]

    def _parse_hosts(self):
        self._hosts = {}

    def _send_req(self, hostname, qtype):
        self.requests.append((hostname, qtype))


def dns_response(hostname, records):
    question = asyncdns.build_address(hostname) + struct.pack('!HH', 1, 1)
    answers = []
    for record_type, value, ttl in records:
        if record_type == asyncdns.QTYPE_CNAME:
            data = asyncdns.build_address(value)
        else:
            family = socket.AF_INET if record_type == asyncdns.QTYPE_A else socket.AF_INET6
            data = socket.inet_pton(family, value)
        answers.append(b'\xc0\x0c' + struct.pack('!HHIH', record_type, 1, ttl, len(data)) + data)
    return (struct.pack('!HBBHHHH', 1, 0x81, 0x80, 1, len(answers), 0, 0) +
            question + b''.join(answers))


class DNSLifetimeTest(unittest.TestCase):
    def test_hot_cache_entry_expires_at_dns_ttl(self):
        resolver = LocalDNSResolver()
        now = [100.0]
        hostname = b'hot.example'
        results = []
        callback = lambda result, error: results.append((result, error))
        with ReplaceAttribute(lru_cache.time, 'time', lambda: now[0]):
            resolver._handle_data(dns_response(hostname, [(1, '192.0.2.1', 2)]))
            for instant in (100.0, 100.5, 101.0, 101.9):
                now[0] = instant
                resolver.resolve(hostname, callback)
                resolver.handle_periodic()
            self.assertEqual(len(results), 4)
            self.assertEqual(resolver.requests, [])
            now[0] = 102.0
            resolver.resolve(hostname, callback)
            self.assertEqual(len(results), 4)
            self.assertEqual(len(resolver.requests), 1)
            resolver._handle_data(dns_response(hostname, [(1, '192.0.2.2', 30)]))
            self.assertEqual(results[-1], ((hostname, '192.0.2.2'), None))

    def test_zero_ttl_delivers_current_answer_without_caching_it(self):
        resolver = LocalDNSResolver()
        hostname = b'zero.example'
        results = []
        resolver.resolve(hostname, lambda result, error: results.append(result))
        resolver._handle_data(dns_response(hostname, [(1, '192.0.2.1', 0)]))
        self.assertEqual(results, [(hostname, '192.0.2.1')])
        resolver.resolve(hostname, lambda result, error: results.append(result))
        self.assertEqual(len(results), 1)
        self.assertEqual(len(resolver.requests), 2)

    def test_cname_ttl_limits_cached_address_lifetime(self):
        resolver = LocalDNSResolver()
        hostname = b'alias.example'
        now = [0.0]
        with ReplaceAttribute(lru_cache.time, 'time', lambda: now[0]):
            resolver._handle_data(dns_response(hostname, [
                (asyncdns.QTYPE_CNAME, b'target.example', 1),
                (asyncdns.QTYPE_A, '192.0.2.1', 60)]))
            now[0] = 1.0
            resolver.resolve(hostname, lambda result, error: None)
        self.assertEqual(len(resolver.requests), 1)

    def test_response_keeps_existing_answer_shape_and_records_ttl(self):
        response = asyncdns.parse_response(dns_response(
            b'ttl.example', [(1, '192.0.2.1', 17)]))
        self.assertEqual(response.answers, [('192.0.2.1', 1, 1)])
        self.assertEqual(response.answer_ttls, [17])

    def test_absolute_hostname_validates_and_completes_resolution(self):
        self.assertTrue(asyncdns.is_valid_hostname(b'absolute.example.'))
        self.assertTrue(asyncdns.is_valid_hostname('absolute.example.'))
        self.assertFalse(asyncdns.is_valid_hostname(b''))
        self.assertFalse(asyncdns.is_valid_hostname(b'absolute.example..'))
        resolver = LocalDNSResolver()
        results = []
        resolver.resolve(b'absolute.example.', lambda result, error: results.append((result, error)))
        self.assertEqual(results, [])
        self.assertEqual(resolver.requests[0][0], b'absolute.example')
        resolver._handle_data(dns_response(b'absolute.example', [(1, '192.0.2.3', 10)]))
        self.assertEqual(results, [((b'absolute.example', '192.0.2.3'), None)])


class DNSCallbackTest(RuntimeTestCase):
    def test_each_same_hostname_waiter_can_be_cancelled(self):
        resolver = LocalDNSResolver()
        results = []
        callback1 = lambda result, error: results.append(1)
        callback2 = lambda result, error: results.append(2)
        resolver.resolve(b'parallel.example', callback1)
        resolver.resolve(b'parallel.example', callback2)
        self.assertEqual(len(resolver._cb_to_hostname), 2)
        resolver.remove_callback(callback2)
        resolver._handle_data(dns_response(b'parallel.example', [(1, '192.0.2.1', 10)]))
        self.assertEqual(results, [1])
        self.assertEqual(resolver._hostname_to_cb, {})
        self.assertEqual(resolver._cb_to_hostname, {})

    def test_cancelling_all_waiters_clears_both_maps_and_status(self):
        resolver = LocalDNSResolver()
        callback1 = lambda result, error: None
        callback2 = lambda result, error: None
        resolver.resolve(b'parallel.example', callback1)
        resolver.resolve(b'parallel.example', callback2)
        resolver.remove_callback(callback2)
        resolver.remove_callback(callback1)
        resolver.remove_callback(callback1)
        self.assertEqual(resolver._hostname_to_cb, {})
        self.assertEqual(resolver._cb_to_hostname, {})
        self.assertEqual(resolver._hostname_status, {})

    def test_same_callback_on_multiple_hostnames_is_fully_removed(self):
        resolver = LocalDNSResolver()
        callback = lambda result, error: None
        resolver.resolve(b'first.example', callback)
        resolver.resolve(b'second.example', callback)
        resolver.remove_callback(callback)
        self.assertEqual(resolver._hostname_to_cb, {})
        self.assertEqual(resolver._cb_to_hostname, {})

    def test_callback_exception_does_not_strand_other_waiters(self):
        resolver = LocalDNSResolver()
        results = []

        def failed_callback(result, error):
            raise ValueError('intentional callback failure')

        resolver.resolve(b'parallel.example', failed_callback)
        resolver.resolve(b'parallel.example', lambda result, error: results.append(result))
        resolver._handle_data(dns_response(b'parallel.example', [(1, '192.0.2.1', 10)]))
        self.assertEqual(results, [(b'parallel.example', '192.0.2.1')])
        self.assertEqual(resolver._hostname_to_cb, {})
        self.assertEqual(resolver._cb_to_hostname, {})

    def test_callback_can_start_fresh_request_for_zero_ttl_name(self):
        resolver = LocalDNSResolver()
        results = []

        def first_callback(result, error):
            results.append('first')
            resolver.resolve(b'zero.example', lambda result, error: results.append('second'))

        resolver.resolve(b'zero.example', first_callback)
        resolver._handle_data(dns_response(b'zero.example', [(1, '192.0.2.1', 0)]))
        self.assertEqual(results, ['first'])
        self.assertEqual(len(resolver._hostname_to_cb[b'zero.example']), 1)
        resolver._handle_data(dns_response(b'zero.example', [(1, '192.0.2.2', 0)]))
        self.assertEqual(results, ['first', 'second'])

    def test_late_dns_answer_does_not_revive_destroyed_handler(self):
        handler = self.make_handler()
        handler._stage = tcprelay.STAGE_DESTROYED
        handler._is_local = True
        handler._chosen_server = ('127.0.0.1', 8388)
        handler._config['fast_open'] = True
        handler._handle_dns_resolved((b'late.example', '127.0.0.1'), None)
        self.assertEqual(handler._stage, tcprelay.STAGE_DESTROYED)


class RecordingLoop(object):
    def __init__(self):
        self.callbacks = []
        self.fds = {}

    def remove_periodic(self, callback):
        self.callbacks.remove(callback)

    def removefd(self, fd):
        del self.fds[fd]

    def remove(self, sock):
        self.removefd(sock.fileno())


def relay_config():
    return {'server': '127.0.0.1', 'server_port': 0,
            'password': 'runtime-test-only', 'method': 'table',
            'protocol': 'origin', 'protocol_param': '',
            'obfs': 'plain', 'obfs_param': '', 'timeout': 5,
            'udp_timeout': 5, 'udp_cache': 16,
            'fast_open': False, 'verbose': False}


class SetupSocket(ControlledSocket):
    def __init__(self, failure):
        ControlledSocket.__init__(self)
        self.failure = failure

    def fail_at(self, operation):
        if self.failure == operation:
            raise socket.error(errno.EADDRINUSE, 'simulated socket setup failure')

    def setsockopt(self, *args):
        self.fail_at('setsockopt')

    def bind(self, address):
        self.fail_at('bind')

    def setblocking(self, blocking):
        self.fail_at('setblocking')

    def listen(self, backlog):
        self.fail_at('listen')


class ListenerStartupTest(unittest.TestCase):
    def test_tcp_constructor_closes_socket_after_each_setup_failure(self):
        for operation in ('setsockopt', 'bind', 'setblocking', 'listen'):
            sock = SetupSocket(operation)
            with ReplaceAttribute(socket, 'socket', lambda *args: sock):
                self.assertRaises(socket.error, tcprelay.TCPRelay,
                                  relay_config(), ResolverRecorder(), False)
            self.assertEqual(sock.close_count, 1, operation)

    def test_udp_constructor_closes_socket_after_each_setup_failure(self):
        for operation in ('bind', 'setblocking'):
            sock = SetupSocket(operation)
            with ReplaceAttribute(socket, 'socket', lambda *args: sock):
                self.assertRaises(socket.error, udprelay.UDPRelay,
                                  relay_config(), ResolverRecorder(), False)
            self.assertEqual(sock.close_count, 1, operation)

    def test_real_tcp_and_udp_bind_conflicts_close_the_failed_socket(self):
        real_socket = socket.socket
        for relay_class, socktype in ((tcprelay.TCPRelay, socket.SOCK_STREAM),
                                     (udprelay.UDPRelay, socket.SOCK_DGRAM)):
            occupied = real_socket(socket.AF_INET, socktype)
            created = []
            try:
                occupied.bind(('127.0.0.1', 0))
                if socktype == socket.SOCK_STREAM:
                    occupied.listen(1)
                config = relay_config()
                config['server_port'] = occupied.getsockname()[1]

                def tracked_socket(*args):
                    sock = real_socket(*args)
                    created.append(sock)
                    return sock

                with ReplaceAttribute(socket, 'socket', tracked_socket):
                    self.assertRaises(socket.error, relay_class, config,
                                      ResolverRecorder(), False)
                self.assertEqual(len(created), 1)
                self.assertEqual(created[0].fileno(), -1)
            finally:
                occupied.close()
                for sock in created:
                    sock.close()


class DNSCloseTest(unittest.TestCase):
    def test_close_handles_partial_loop_registration_and_is_idempotent(self):
        for fd_registered, callback_registered in ((False, False),
                                                   (True, False),
                                                   (False, True),
                                                   (True, True)):
            resolver = LocalDNSResolver()
            loop = RecordingLoop()
            sock = ControlledSocket()
            resolver._loop = loop
            resolver._sock = sock
            if fd_registered:
                loop.fds[sock.fileno()] = sock
            if callback_registered:
                loop.callbacks.append(resolver.handle_periodic)
            resolver.close()
            resolver.close()
            self.assertEqual(sock.close_count, 1)
            self.assertEqual(resolver._sock, None)
            self.assertEqual(resolver._loop, None)
            self.assertEqual(loop.fds, {})
            self.assertEqual(loop.callbacks, [])

    def test_close_after_kernel_registration_failure_still_closes_socket(self):
        resolver = LocalDNSResolver()
        loop = RecordingLoop()
        sock = ControlledSocket()
        resolver._loop = loop
        resolver._sock = sock
        loop.callbacks.append(resolver.handle_periodic)

        def remove_unregistered_socket(sock):
            raise socket.error(errno.ENOENT, 'fd was not registered')

        loop.remove = remove_unregistered_socket
        resolver.close()
        self.assertEqual(sock.close_count, 1)
        self.assertEqual(resolver._sock, None)
        self.assertEqual(resolver._loop, None)

    def test_close_releases_pending_callback_references(self):
        resolver = LocalDNSResolver()

        class WaitingConnection(object):
            def on_resolved(self, result, error):
                raise AssertionError('closing must cancel pending resolution')

        connection = WaitingConnection()
        reference = weakref.ref(connection)
        resolver.resolve(b'pending.example', connection.on_resolved)
        del connection
        resolver.close()
        gc.collect()
        self.assertEqual(reference(), None)
        self.assertEqual(resolver._hostname_to_cb, {})
        self.assertEqual(resolver._cb_to_hostname, {})
        self.assertEqual(resolver._hostname_status, {})


class UDPRelayCloseTest(unittest.TestCase):
    def make_relay(self, loop):
        relay = udprelay.UDPRelay.__new__(udprelay.UDPRelay)
        relay._eventloop = loop
        relay._server_socket = ControlledSocket()
        relay._listen_port = 0
        relay._closed = False
        relay._is_local = True
        relay._sockets = set()
        relay._client_fd_to_server_addr = {}
        relay._cache = lru_cache.LRUCache(close_callback=relay._close_client_pair)
        relay._cache_dns_client = lru_cache.LRUCache(close_callback=relay._close_client_pair)
        return relay

    def test_close_before_loop_registration_is_idempotent(self):
        for next_tick in (False, True):
            relay = self.make_relay(None)
            sock = relay._server_socket
            relay.close(next_tick)
            self.assertEqual(sock.close_count, 1)
            relay.close()
            self.assertEqual(sock.close_count, 1)
            self.assertEqual(relay._server_socket, None)

    def test_close_handles_missing_loop_registrations(self):
        for fd_registered, callback_registered in ((False, False),
                                                   (True, False),
                                                   (False, True),
                                                   (True, True)):
            loop = RecordingLoop()
            relay = self.make_relay(loop)
            sock = relay._server_socket
            if fd_registered:
                loop.fds[sock.fileno()] = sock
            if callback_registered:
                loop.callbacks.append(relay.handle_periodic)
            relay.close()
            relay.close()
            self.assertEqual(sock.close_count, 1)
            self.assertEqual(relay._eventloop, None)
            self.assertEqual(loop.fds, {})
            self.assertEqual(loop.callbacks, [])

    def test_close_keeps_loop_until_all_cached_clients_are_released(self):
        loop = RecordingLoop()
        relay = self.make_relay(loop)
        listener = relay._server_socket
        loop.fds[listener.fileno()] = listener
        loop.callbacks.append(relay.handle_periodic)
        clients = []
        for fd, cache in ((100, relay._cache), (101, relay._cache_dns_client)):
            client = ControlledSocket()
            client.fd = fd
            clients.append(client)
            relay._sockets.add(fd)
            relay._client_fd_to_server_addr[fd] = ('127.0.0.1', fd)
            loop.fds[fd] = client
            cache[fd] = (client, None)
        relay.close()
        relay.close()
        self.assertEqual(listener.close_count, 1)
        self.assertEqual([client.close_count for client in clients], [1, 1])
        self.assertEqual(loop.fds, {})
        self.assertEqual(loop.callbacks, [])
        self.assertEqual(relay._eventloop, None)
        self.assertEqual(relay._sockets, set())

    def test_late_dns_callback_does_not_resume_a_closed_relay(self):
        relay = self.make_relay(None)
        relay.close()
        lookups = []

        def unexpected_lookup(*args):
            lookups.append(args)
            return []

        with ReplaceAttribute(socket, 'getaddrinfo', unexpected_lookup):
            relay._handle_server_dns_resolved('', (b'late.example', 80),
                '127.0.0.1', (b'payload', ('127.0.0.1', 12345), None, 0))
        self.assertEqual(lookups, [])


class PeriodicCloseTest(unittest.TestCase):
    def test_adjacent_tcp_udp_deferred_closes_finish_in_one_periodic_cycle(self):
        loop = eventloop.EventLoop()
        tcp = tcprelay.TCPRelay(relay_config(), ResolverRecorder(), False)
        config = relay_config()
        config['server_port'] = tcp._server_socket.getsockname()[1]
        udp = udprelay.UDPRelay(config, ResolverRecorder(), False)
        tcp_sock, udp_sock = tcp._server_socket, udp._server_socket
        try:
            tcp.add_to_loop(loop)
            udp.add_to_loop(loop)
            loop.add_periodic(loop.stop)
            tcp.close(next_tick=True)
            udp.close(next_tick=True)
            loop._last_time = 0
            loop.poll = lambda timeout: []
            loop.run()
            self.assertEqual(tcp_sock.fileno(), -1)
            self.assertEqual(udp_sock.fileno(), -1)
            self.assertEqual(loop._periodic_callbacks, [loop.stop])
        finally:
            tcp.close()
            if udp._server_socket is not None:
                udp.close()
            if loop.stop in loop._periodic_callbacks:
                loop.remove_periodic(loop.stop)


class RelayCloseTest(unittest.TestCase):
    def make_relay(self, loop):
        relay = tcprelay.TCPRelay.__new__(tcprelay.TCPRelay)
        relay._eventloop = loop
        relay._server_socket = ControlledSocket()
        relay._server_socket_fd = 99
        relay._listen_port = 0
        relay._fd_to_handlers = {}
        relay._timeout_cache = lru_cache.LRUCache()
        relay._closed = False
        return relay

    def test_deferred_close_removes_periodic_reference(self):
        loop = RecordingLoop()
        relay = self.make_relay(loop)
        sock = relay._server_socket
        loop.fds[99] = sock
        loop.callbacks.append(relay.handle_periodic)
        relay.close(True)
        self.assertEqual(sock.close_count, 0)
        relay.handle_periodic()
        self.assertEqual(loop.callbacks, [])
        self.assertEqual(sock.close_count, 1)
        relay.handle_periodic()
        relay.close()
        reference = weakref.ref(relay)
        del relay
        gc.collect()
        self.assertEqual(reference(), None)

    def test_close_before_registration_is_idempotent(self):
        relay = self.make_relay(None)
        sock = relay._server_socket
        relay.close()
        relay.close()
        self.assertEqual(sock.close_count, 1)
        self.assertEqual(relay._server_socket, None)

    def test_close_after_partial_registration_releases_socket(self):
        for registered_fd in (False, True):
            loop = RecordingLoop()
            relay = self.make_relay(loop)
            sock = relay._server_socket
            if registered_fd:
                loop.fds[99] = sock
            relay.close()
            self.assertEqual(loop.fds, {})
            self.assertEqual(sock.close_count, 1)
            self.assertEqual(relay._eventloop, None)

    def test_close_after_failed_kernel_registration_releases_socket(self):
        loop = RecordingLoop()
        relay = self.make_relay(loop)
        sock = relay._server_socket
        loop.fds[99] = sock

        def remove_unregistered_fd(fd):
            del loop.fds[fd]
            raise socket.error(errno.ENOENT, 'fd was not registered')

        loop.removefd = remove_unregistered_fd
        relay.close()
        self.assertEqual(sock.close_count, 1)
        self.assertEqual(loop.fds, {})


class IPv6ProbeLifecycleTest(unittest.TestCase):
    def test_successful_probe_closes_its_socket(self):
        probe = ControlledSocket()
        probe.connect = lambda address: None
        with ReplaceAttribute(asyncdns.socket, 'socket', lambda *args: probe):
            self.assertTrue(asyncdns.detect_ipv6_supprot())
        self.assertEqual(probe.close_count, 1)

    def test_failed_probe_closes_its_socket(self):
        probe = ControlledSocket()

        def fail_connect(address):
            raise socket.error(errno.EAFNOSUPPORT, 'IPv6 unavailable')

        probe.connect = fail_connect
        with ReplaceAttribute(asyncdns.socket, 'socket', lambda *args: probe):
            self.assertFalse(asyncdns.detect_ipv6_supprot())
        self.assertEqual(probe.close_count, 1)


class IPv6FallbackTest(unittest.TestCase):
    def test_compression_uses_longest_run_and_keeps_single_zero_groups(self):
        addresses = [
            ((0, 0, 0, 0, 0, 0, 0, 0), b'::'),
            ((0, 0, 0, 0, 0, 0, 0, 1), b'::1'),
            ((0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), b'2001:db8::'),
            ((0x2001, 0, 1, 0, 1, 0, 0, 1), b'2001:0:1:0:1::1'),
            ((0x2001, 0, 0, 1, 0, 0, 1, 1), b'2001::1:0:0:1:1'),
            ((0x2001, 0xdb8, 0, 1, 2, 3, 4, 5), b'2001:db8:0:1:2:3:4:5'),
            ((0xabcd, 1, 2, 3, 4, 5, 6, 7), b'abcd:1:2:3:4:5:6:7')]
        for groups, expected in addresses:
            packed = struct.pack('!8H', *groups)
            actual = common.inet_ntop(socket.AF_INET6, packed)
            self.assertEqual(actual, expected)
            self.assertEqual(socket.inet_pton(socket.AF_INET6, common.to_str(actual)), packed)


if __name__ == '__main__':
    unittest.main()
