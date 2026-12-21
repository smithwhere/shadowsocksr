"""Active shared-listener account deletion/reuse regressions."""
from __future__ import absolute_import, division, print_function, with_statement

import os
import socket
import struct
import sys
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import server_pool
from benchmark_relay import EchoService, RelayPair, recv_exact
from shadowsocks import common, encrypt, eventloop, tcprelay, udprelay
from test_runtime_regressions import (ControlledSocket, Record, ReplaceAttribute,
                                      ResolverRecorder, RuntimeTestCase,
                                      relay_config)


USER = 19001
OTHER = 19002
UID = struct.pack('<I', USER)
OTHER_UID = struct.pack('<I', OTHER)
USERS = {USER: {'password': 'identity-test-only'},
         OTHER: {'password': 'unrelated-test-only'}}


def shared_relay(relay_class):
    config = relay_config()
    config.update(protocol='auth_aes128_sha1',
                  protocol_param='64#19001:identity-test-only,19002:unrelated-test-only')
    return relay_class(config, ResolverRecorder(), False)


class DatagramSocket(ControlledSocket):
    def __init__(self, data):
        ControlledSocket.__init__(self)
        self.data = data

    def recvfrom(self, length):
        return self.data, ('127.0.0.1', 12345)


class ActiveAccountIdentityTest(RuntimeTestCase):
    def setUp(self):
        self.relays = []

    def tearDown(self):
        for relay in self.relays:
            relay.close()

    def relay(self, relay_class=tcprelay.TCPRelay):
        relay = shared_relay(relay_class)
        self.relays.append(relay)
        return relay

    def handler(self, relay, uid=UID, sock=None):
        handler = self.make_handler(sock)
        handler._server = relay
        handler.speed_tester_u = tcprelay.SpeedTester()
        handler.speed_tester_d = tcprelay.SpeedTester()
        handler._local_sock_fd = 10
        handler._remote_sock_fd = 11
        handler._remotev6_sock_fd = None
        handler._update_user(uid)
        return handler

    def replace_user(self, relay):
        relay.update_users({OTHER: USERS[OTHER]})
        relay.update_users(USERS)

    def decode_initial_tcp_during_edit(self, edit, bind_before=False):
        relay = self.relay()
        original_generation = relay._user_generations[UID]
        handler = self.make_handler()
        handler._server = relay
        handler._dns_resolver = relay._dns_resolver
        handler._stage = tcprelay.STAGE_INIT
        handler.speed_tester_u = tcprelay.SpeedTester()
        handler.speed_tester_d = tcprelay.SpeedTester()
        info = Record()
        handler._obfs = Record(server_decode=lambda data: (data, False, False),
                               get_overhead=lambda is_local: 0,
                               get_server_info=lambda: info)
        handler._encryptor = Record()

        def authenticate(data):
            if bind_before:
                handler._update_user(UID)
            edit(relay)
            if not bind_before:
                handler._update_user(UID)
            return data, False

        handler._protocol = Record(server_post_decrypt=authenticate,
                                   get_overhead=lambda is_local: 0,
                                   get_server_info=lambda: info)
        packet = common.pack_addr(b'identity-auth.example') + struct.pack('>H', 80) + b'payload'
        handler._local_sock.reads = [packet]
        handler._on_local_read()
        return relay, handler, original_generation

    def assert_initial_tcp_survives_edit(self, edit):
        relay, handler, original_generation = self.decode_initial_tcp_during_edit(edit)
        self.assertEqual(handler._stage, tcprelay.STAGE_DNS)
        self.assertEqual(len(relay._dns_resolver.requests), 1)
        self.assertEqual(handler._data_to_write_to_remote, [b'payload'])
        self.assertIs(handler._user_generation, original_generation)
        self.assertTrue(original_generation[2])

    def test_unrelated_add_during_tcp_auth_keeps_unchanged_user(self):
        self.assert_initial_tcp_survives_edit(
            lambda relay: relay.add_user(struct.pack('<I', 19003), {'password': 'added-test-only'}))

    def test_unrelated_delete_during_tcp_auth_keeps_unchanged_user(self):
        self.assert_initial_tcp_survives_edit(lambda relay: relay.del_user(OTHER_UID))

    def test_target_recreation_during_tcp_auth_rejects_new_generation(self):
        relay, handler, original_generation = self.decode_initial_tcp_during_edit(self.replace_user)
        self.assertEqual(handler._stage, tcprelay.STAGE_DESTROYED)
        self.assertEqual(relay._dns_resolver.requests, [])
        self.assertEqual(handler._data_to_write_to_remote, [])
        self.assertFalse(original_generation[2])
        self.assertIsNot(handler._user_generation, original_generation)

    def test_target_recreation_after_tcp_auth_binding_rejects_old_generation(self):
        relay, handler, original_generation = self.decode_initial_tcp_during_edit(
            self.replace_user, bind_before=True)
        self.assertEqual(handler._stage, tcprelay.STAGE_DESTROYED)
        self.assertEqual(relay._dns_resolver.requests, [])
        self.assertEqual(handler._data_to_write_to_remote, [])
        self.assertFalse(original_generation[2])
        self.assertIs(handler._user_generation, original_generation)

    def decode_udp_during_edit(self, edit):
        relay = self.relay(udprelay.UDPRelay)
        original_generation = relay._user_generations[UID]
        packet = common.pack_addr(b'identity-auth.example') + struct.pack('>H', 80) + b'payload'

        def authenticate(data):
            edit(relay)
            return data, UID

        protocol = Record(obfs=Record(server_info=Record(key=b'', recv_iv=b'')),
                          server_udp_post_decrypt=authenticate)
        with ReplaceAttribute(relay, '_server_socket', DatagramSocket(packet)), \
                ReplaceAttribute(relay, '_protocol', protocol), \
                ReplaceAttribute(encrypt, 'encrypt_all_iv', lambda key, method, op, data, iv: data):
            relay._handle_server()
        return relay, original_generation

    def assert_udp_survives_edit(self, edit):
        relay, original_generation = self.decode_udp_during_edit(edit)
        self.assertEqual(len(relay._dns_resolver.requests), 1)
        self.assertIs(relay._user_generations[UID], original_generation)
        self.assertTrue(original_generation[2])

    def test_unrelated_add_during_udp_decode_keeps_unchanged_user(self):
        self.assert_udp_survives_edit(
            lambda relay: relay.add_user(struct.pack('<I', 19003), {'password': 'added-test-only'}))

    def test_unrelated_delete_during_udp_decode_keeps_unchanged_user(self):
        self.assert_udp_survives_edit(lambda relay: relay.del_user(OTHER_UID))

    def test_target_recreation_during_udp_auth_rejects_new_generation(self):
        relay, original_generation = self.decode_udp_during_edit(self.replace_user)
        self.assertEqual(relay._dns_resolver.requests, [])
        self.assertEqual(relay._sockets, set())
        self.assertFalse(original_generation[2])
        self.assertIsNot(relay._user_generations[UID], original_generation)

    def test_quick_reuse_invalidates_old_tcp_event_without_closing_other_user(self):
        relay = self.relay()
        old = self.handler(relay)
        other = self.handler(relay, OTHER_UID)
        old._data_to_write_to_local = [b'old-buffered-reply']
        other._data_to_write_to_local = [b'unrelated-reply']
        self.replace_user(relay)
        old.handle_event(old._local_sock, old._local_sock_fd, eventloop.POLL_OUT)
        other.handle_event(other._local_sock, other._local_sock_fd, eventloop.POLL_OUT)
        self.assertEqual(old._stage, tcprelay.STAGE_DESTROYED)
        self.assertEqual(old._local_sock.sent, b'')
        self.assertEqual(other._stage, tcprelay.STAGE_STREAM)
        self.assertEqual(other._local_sock.sent, b'unrelated-reply')

    def test_old_queued_write_cannot_charge_recreated_uid(self):
        relay = self.relay()
        old = self.handler(relay)
        old._write_to_sock(b'first', old._remote_sock)
        self.replace_user(relay)
        baseline = relay.get_users_ud()[0][UID]
        old._write_to_sock(b'old-after-reuse', old._remote_sock)
        fresh = self.handler(relay)
        fresh._write_to_sock(b'new', fresh._remote_sock)
        self.assertEqual(relay.get_users_ud()[0][UID] - baseline, 3)
        self.assertEqual(old._remote_sock.sent, b'first')
        self.assertEqual(fresh._remote_sock.sent, b'new')

    def test_delete_inside_send_syscall_cannot_charge_new_generation(self):
        relay = self.relay()
        old = self.handler(relay)
        old._write_to_sock(b'first', old._remote_sock)
        baseline = relay.get_users_ud()[0][UID]

        def send_across_deletion(data):
            self.replace_user(relay)
            return len(data)

        old._remote_sock.send = send_across_deletion
        old._write_to_sock(b'already-in-syscall', old._remote_sock)
        fresh = self.handler(relay)
        fresh._write_to_sock(b'new', fresh._remote_sock)
        self.assertEqual(relay.get_users_ud()[0][UID] - baseline, 3)

    def test_delete_during_tcp_reply_encoding_drops_old_downstream(self):
        relay = self.relay()
        old = self.handler(relay)
        old._overhead = 0
        old._recv_buffer_size = 65536
        old._recv_pack_id = 0
        old._remote_sock.reads = [b'old-reply']
        old._protocol = Record(server_pre_encrypt=lambda data: data)
        old._obfs = Record(server_encode=lambda data: data)

        def encode(data):
            self.replace_user(relay)
            return data

        old._encryptor = Record(encrypt=encode)
        old._on_remote_read(True)
        self.assertEqual(relay.get_users_ud()[1].get(UID, 0), 0)
        self.assertEqual(old._local_sock.sent, b'')
        self.assertEqual(old._stage, tcprelay.STAGE_DESTROYED)

    def test_password_replacement_invalidates_old_handler_but_keeps_total(self):
        relay = self.relay()
        old = self.handler(relay)
        old._write_to_sock(b'first', old._remote_sock)
        relay.add_user(UID, {'password': 'replacement-test-only'})
        old._write_to_sock(b'stale', old._remote_sock)
        fresh = self.handler(relay)
        fresh._write_to_sock(b'new', fresh._remote_sock)
        self.assertEqual(relay.get_users_ud()[0][UID], 8)
        self.assertEqual(old._stage, tcprelay.STAGE_DESTROYED)

    def test_limit_updates_preserve_generation_and_explicit_zero(self):
        relay = self.relay()
        relay._config['speed_limit_per_user'] = 4
        old = self.handler(relay)
        old._config['speed_limit_per_con'] = 2
        old._write_to_sock(b'first', old._remote_sock)
        generation = old._user_generation
        relay.add_user(UID, {'password': USERS[USER]['password'], 'speed_limit_per_user': 7})
        old._update_user(UID)
        self.assertIs(old._user_generation, generation)
        self.assertEqual(old.speed_tester_u.max_speed, 2048)
        self.assertEqual(relay.speed_tester_u(USER).max_speed, 7168)
        relay.add_user(UID, {'password': USERS[USER]['password'],
                             'speed_limit_per_user': 0, 'speed_limit_per_con': 0})
        old._update_user(UID)
        self.assertIs(old._user_generation, generation)
        self.assertEqual(old.speed_tester_u.max_speed, 0)
        self.assertEqual(relay.speed_tester_u(USER).max_speed, 0)
        old._write_to_sock(b'next', old._remote_sock)
        self.assertEqual(relay.get_users_ud()[0][UID], 9)

    def test_tcp_dns_completion_does_not_create_socket_for_old_generation(self):
        relay = self.relay()
        old = self.handler(relay)
        old._stage = tcprelay.STAGE_DNS
        old._remote_address = ('old.example', 80)
        created = []

        def create_remote(*args):
            created.append(args)
            raise RuntimeError('a deleted account must not open a socket')

        old._create_remote_socket = create_remote
        self.replace_user(relay)
        old._handle_dns_resolved(('old.example', '127.0.0.1'), None)
        self.assertEqual(created, [])
        self.assertEqual(old._stage, tcprelay.STAGE_DESTROYED)

    def test_udp_over_tcp_dns_completion_drops_old_generation(self):
        relay = self.relay()
        old = self.handler(relay)
        self.replace_user(relay)
        lookups = []

        def lookup(*args):
            lookups.append(args)
            return []

        with ReplaceAttribute(socket, 'getaddrinfo', lookup):
            old._handle_server_dns_resolved('', ('old.example', 80), '127.0.0.1', b'old')
        self.assertEqual(lookups, [])
        self.assertEqual(old._stage, tcprelay.STAGE_DESTROYED)

    def test_udp_dns_completion_keeps_request_generation(self):
        relay = self.relay(udprelay.UDPRelay)
        packet = common.pack_addr(b'identity-dns.example') + struct.pack('>H', 80) + b'payload'
        incoming = DatagramSocket(packet)
        protocol = Record(obfs=Record(server_info=Record(key=b'', recv_iv=b'')),
                          server_udp_post_decrypt=lambda data: (data, UID))
        with ReplaceAttribute(relay, '_server_socket', incoming), \
                ReplaceAttribute(relay, '_protocol', protocol), \
                ReplaceAttribute(encrypt, 'encrypt_all_iv', lambda key, method, op, data, iv: data):
            relay._handle_server()
        self.assertEqual(len(relay._dns_resolver.requests), 1)
        callback = relay._dns_resolver.requests[0][1]
        self.replace_user(relay)
        lookups = []

        def lookup(*args):
            lookups.append(args)
            return []

        with ReplaceAttribute(socket, 'getaddrinfo', lookup):
            callback(('identity-dns.example', '127.0.0.1'), None)
        self.assertEqual(lookups, [])
        self.assertEqual(relay._sockets, set())

    def test_udp_delete_during_decode_does_not_bind_new_generation(self):
        relay = self.relay(udprelay.UDPRelay)
        packet = common.pack_addr(b'identity-decode.example') + struct.pack('>H', 80) + b'payload'
        protocol = Record(obfs=Record(server_info=Record(key=b'', recv_iv=b'')),
                          server_udp_post_decrypt=lambda data: (data, UID))

        def decode(key, method, operation, data, iv):
            self.replace_user(relay)
            return data

        with ReplaceAttribute(relay, '_server_socket', DatagramSocket(packet)), \
                ReplaceAttribute(relay, '_protocol', protocol), \
                ReplaceAttribute(encrypt, 'encrypt_all_iv', decode):
            relay._handle_server()
        self.assertEqual(relay._dns_resolver.requests, [])
        self.assertEqual(relay._sockets, set())

    def test_pool_forget_invalidates_only_selected_active_shared_user(self):
        pool = server_pool.ServerPool.__new__(server_pool.ServerPool)
        pool.tcp_servers_pool = {}
        pool.udp_servers_pool = {}
        pool.tcp_ipv6_servers_pool = {}
        pool.udp_ipv6_servers_pool = {}
        for relay_class, name in ((tcprelay.TCPRelay, 'tcp_servers_pool'),
                                  (udprelay.UDPRelay, 'udp_servers_pool')):
            relay = self.relay(relay_class)
            getattr(pool, name)[19000] = relay
            relay.add_transfer_u(UID, 100)
            relay.add_transfer_u(OTHER_UID, 50)
        pool.exclude_retiring_user(USER)
        for relay in (pool.tcp_servers_pool[19000], pool.udp_servers_pool[19000]):
            self.assertNotIn(UID, relay.server_users)
            self.assertIn(OTHER_UID, relay.server_users)
            self.assertFalse(relay._closed)
        self.assertEqual(pool.get_servers_transfer(), {USER: [200, 0], OTHER: [100, 0]})


class LoopbackResolver(object):
    """All real-socket tests use literal private addresses."""
    def resolve(self, hostname, callback):
        if not common.is_ip(hostname):
            raise AssertionError('unexpected external DNS request')
        callback((hostname, common.to_str(hostname)), None)

    def remove_callback(self, callback):
        pass


class ActiveSharedLoopbackTest(unittest.TestCase):
    def exercise(self, protocol):
        echo = EchoService()
        loop = eventloop.EventLoop()
        resolver = LoopbackResolver()
        relays, sockets, errors = [], [], []
        thread = None
        try:
            config = relay_config()
            config.update(method='aes-128-cfb', protocol=protocol, timeout=30,
                          speed_limit_per_user=0, speed_limit_per_con=0,
                          protocol_param='64#19001:identity-test-only,19002:unrelated-test-only')
            tcp = tcprelay.TCPRelay(config, resolver, False)
            relays.append(tcp)
            config['server_port'] = tcp._server_socket.getsockname()[1]
            udp = udprelay.UDPRelay(config, resolver, False)
            relays.append(udp)
            endpoints = {}
            for user in (USER, OTHER):
                local = dict(config, local_address='127.0.0.1', local_port=0,
                             protocol_param='%d:%s' % (user, USERS[user]['password']))
                client_tcp = tcprelay.TCPRelay(local, resolver, True)
                relays.append(client_tcp)
                local['local_port'] = client_tcp._server_socket.getsockname()[1]
                relays.append(udprelay.UDPRelay(local, resolver, True))
                endpoints[user] = Record(local_port=local['local_port'])
            for relay in relays:
                relay.add_to_loop(loop)

            def run():
                try:
                    loop.run()
                except BaseException as exc:
                    errors.append(repr(exc))

            thread = threading.Thread(target=run)
            thread.daemon = True
            thread.start()
            old = RelayPair.connect(endpoints[USER], echo.port)
            other = RelayPair.connect(endpoints[OTHER], echo.port)
            sockets.extend((old, other))
            for sock in (old, other):
                sock.sendall(b'initial')
                self.assertEqual(recv_exact(sock, 7), b'initial')

            user_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            user_udp.settimeout(2)
            other_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            other_udp.settimeout(2)
            held = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            held.bind(('127.0.0.1', 0))
            held.settimeout(2)
            sockets.extend((user_udp, other_udp, held))

            def udp_packet(sock, user, target, payload):
                header = b'\x00\x00\x00\x01' + socket.inet_aton('127.0.0.1')
                header += struct.pack('>H', target)
                sock.sendto(header + payload, ('127.0.0.1', endpoints[user].local_port))
                return header

            header = udp_packet(other_udp, OTHER, echo.port, b'other-before')
            self.assertEqual(other_udp.recvfrom(65535)[0], header + b'other-before')
            udp_packet(user_udp, USER, held.getsockname()[1], b'old-pending')
            request, upstream_address = held.recvfrom(65535)
            self.assertEqual(request, b'old-pending')
            deadline = time.time() + 2
            while udp.get_users_ud()[0].get(UID, 0) < len(request) and time.time() < deadline:
                time.sleep(0.001)
            self.assertEqual(udp.get_users_ud()[0][UID], len(request))
            old_tcp_generation = tcp._user_generations[UID]
            old_udp_generation = udp._user_generations[UID]
            other_tcp_generation = tcp._user_generations[OTHER_UID]
            other_udp_generation = udp._user_generations[OTHER_UID]

            pool = server_pool.ServerPool.__new__(server_pool.ServerPool)
            pool.tcp_servers_pool = {config['server_port']: tcp}
            pool.udp_servers_pool = {config['server_port']: udp}
            pool.tcp_ipv6_servers_pool = {}
            pool.udp_ipv6_servers_pool = {}
            pool.exclude_retiring_user(USER)
            baseline = pool.get_servers_transfer()[USER]
            tcp.update_users(USERS)
            udp.update_users(USERS)
            self.assertFalse(old_tcp_generation[2])
            self.assertFalse(old_udp_generation[2])
            self.assertIs(tcp._user_generations[OTHER_UID], other_tcp_generation)
            self.assertIs(udp._user_generations[OTHER_UID], other_udp_generation)

            def check_late_reply(expected):
                # The peer emits this reply after reuse. Cover both an old
                # cached socket and replacement by a new generation's socket.
                held.sendto(b'late-old-reply', upstream_address)
                user_udp.settimeout(0.15)
                self.assertRaises(socket.timeout, user_udp.recvfrom, 65535)
                self.assertEqual(pool.get_servers_transfer()[USER], expected)

            if protocol == 'auth_aes128_sha1':
                check_late_reply(baseline)
            old.settimeout(2)
            try:
                old.sendall(b'old-after-reuse')
                self.assertEqual(old.recv(128), b'')
            except socket.error as exc:
                if isinstance(exc, socket.timeout):
                    raise
            self.assertEqual(pool.get_servers_transfer()[USER], baseline)

            fresh = RelayPair.connect(endpoints[USER], echo.port)
            sockets.append(fresh)
            fresh.sendall(b'new-tcp')
            self.assertEqual(recv_exact(fresh, 7), b'new-tcp')
            user_udp.settimeout(2)
            header = udp_packet(user_udp, USER, echo.port, b'new-udp')
            self.assertEqual(user_udp.recvfrom(65535)[0], header + b'new-udp')
            self.assertEqual(pool.get_servers_transfer()[USER][0] - baseline[0], 14)
            if protocol == 'auth_aes128_md5':
                check_late_reply(pool.get_servers_transfer()[USER])
            other.sendall(b'other-still-connected')
            self.assertEqual(recv_exact(other, 21), b'other-still-connected')
            header = udp_packet(other_udp, OTHER, echo.port, b'other-after')
            self.assertEqual(other_udp.recvfrom(65535)[0], header + b'other-after')
            self.assertFalse(errors, repr(errors))
        finally:
            for sock in sockets:
                sock.close()
            loop.stop()
            if thread:
                thread.join(eventloop.TIMEOUT_PRECISION + 1)
            for relay in reversed(relays):
                relay.close()
            echo.close()
            self.assertFalse(thread and thread.is_alive(), 'loop did not stop')
            self.assertFalse(errors, repr(errors))

    def test_sha1_active_shared_tcp_udp_delete_and_recreate(self):
        self.exercise('auth_aes128_sha1')

    def test_md5_active_shared_tcp_udp_delete_and_recreate(self):
        self.exercise('auth_aes128_md5')


if __name__ == '__main__':
    unittest.main()
