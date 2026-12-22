"""Scheduling and receive sizes at the TCP and UDP socket boundaries."""

import errno
import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shadowsocks import eventloop, tcprelay, udprelay
from test_runtime_regressions import relay_config


class UDPReadinessTest(unittest.TestCase):
    def setUp(self):
        self.relay = udprelay.UDPRelay.__new__(udprelay.UDPRelay)
        self.relay._server_socket = object()
        self.relay._sockets = {10}
        self.relay._config = {'verbose': False}
        self.relay._handle_server = Mock()
        self.relay._handle_client = Mock()
        self.upstream = object()

    def test_server_datagram_counts_as_progress(self):
        self.assertTrue(self.relay.handle_event(
            self.relay._server_socket, 9, eventloop.POLL_IN))
        self.relay._handle_server.assert_called_once_with()

    def test_reply_datagram_counts_as_progress(self):
        self.assertTrue(self.relay.handle_event(
            self.upstream, 10, eventloop.POLL_IN))
        self.relay._handle_client.assert_called_once_with(self.upstream)

    @patch.object(udprelay.shell, 'print_exception')
    def test_failed_reads_keep_idle_backoff(self, report):
        for callback in (self.relay._handle_server, self.relay._handle_client):
            callback.side_effect = BlockingIOError(errno.EAGAIN, 'retry')
        self.assertFalse(self.relay.handle_event(
            self.relay._server_socket, 9, eventloop.POLL_IN))
        self.assertFalse(self.relay.handle_event(
            self.upstream, 10, eventloop.POLL_IN))
        self.assertEqual(report.call_count, 2)

    def test_eagain_server_socket_send_is_retried_on_writable_event(self):
        relay = udprelay.UDPRelay.__new__(udprelay.UDPRelay)
        relay._server_socket = Mock()
        relay._server_socket.sendto.side_effect = [
            BlockingIOError(errno.EAGAIN, 'full'), None]
        relay._data_to_write_to_server_socket = udprelay.deque()
        relay._pending_server_socket_bytes = 0
        relay._eventloop = Mock()
        relay._closed = False
        relay._sockets = set()
        relay._config = {'verbose': False}
        address = ('127.0.0.1', 1080)

        self.assertFalse(relay.write_to_server_socket(b'payload', address))
        self.assertEqual(len(relay._data_to_write_to_server_socket), 1)

        self.assertTrue(relay.handle_event(
            relay._server_socket, 0, eventloop.POLL_OUT))
        self.assertEqual(len(relay._data_to_write_to_server_socket), 0)
        self.assertEqual(relay._server_socket.sendto.call_args_list[1].args,
                         (b'payload', address))

    def test_server_socket_writable_registration_only_changes_on_transition(self):
        relay = udprelay.UDPRelay.__new__(udprelay.UDPRelay)
        relay._server_socket = Mock()
        relay._server_socket.sendto.side_effect = BlockingIOError(
            errno.EAGAIN, 'full')
        relay._data_to_write_to_server_socket = udprelay.deque()
        relay._pending_server_socket_bytes = 0
        relay._server_socket_writable = False
        relay._eventloop = Mock()
        address = ('127.0.0.1', 1080)

        self.assertFalse(relay.write_to_server_socket(b'one', address))
        self.assertFalse(relay.write_to_server_socket(b'two', address))
        relay._eventloop.modify.assert_called_once_with(
            relay._server_socket, eventloop.POLL_IN | eventloop.POLL_ERR |
            eventloop.POLL_OUT)


class EventLoopRegistrationTest(unittest.TestCase):
    def test_repeated_mode_is_not_re_registered(self):
        class Implementation(object):
            def __init__(self):
                self.register_calls = []
                self.modify_calls = []
                self.unregister_calls = []
            def register(self, fd, mode):
                self.register_calls.append((fd, mode))
            def modify(self, fd, mode):
                self.modify_calls.append((fd, mode))
            def unregister(self, fd):
                self.unregister_calls.append(fd)
            def close(self):
                pass

        class Socket(object):
            def fileno(self):
                return 42

        implementation = Implementation()
        loop = eventloop.EventLoop.__new__(eventloop.EventLoop)
        loop._impl = implementation
        loop._fdmap = {}
        loop._fdmodes = {}
        sock = Socket()
        loop.add(sock, eventloop.POLL_IN, self)
        loop.modify(sock, eventloop.POLL_IN)
        loop.modify(sock, eventloop.POLL_OUT)
        self.assertEqual(implementation.register_calls, [(42, eventloop.POLL_IN)])
        self.assertEqual(implementation.modify_calls, [(42, eventloop.POLL_OUT)])

    def test_select_modify_updates_only_requested_memberships(self):
        loop = eventloop.SelectLoop()
        loop.register(7, eventloop.POLL_IN | eventloop.POLL_ERR)
        loop.modify(7, eventloop.POLL_IN | eventloop.POLL_OUT)
        self.assertEqual(loop._r_list, {7})
        self.assertEqual(loop._w_list, {7})
        self.assertEqual(loop._x_list, set())


class TCPReadSizeTest(unittest.TestCase):
    def make_handler(self, local=False, active=True, **options):
        config = relay_config()
        config.update(options)
        server = Mock(_listen_port=8388, _user_revision=0, server_users={})
        limit = config.get('speed_limit_per_user', 0)
        server.speed_tester_u.return_value = tcprelay.SpeedTester(limit)
        server.speed_tester_d.return_value = tcprelay.SpeedTester(limit)
        sock = Mock()
        sock.getpeername.return_value = ('127.0.0.1', 12345)
        sock.getsockname.return_value = ('127.0.0.1', 8388)
        sock.getsockopt.return_value = 1460
        sock.fileno.return_value = 12
        handler = tcprelay.TCPRelayHandler(
            server, {}, Mock(), sock, config, Mock(), local)
        handler._remote_sock = Mock()
        handler._stage = tcprelay.STAGE_STREAM
        if active:
            handler._bulk_active = True
        # Observe the actual recv() arguments without passing any data on.
        for source in (sock, handler._remote_sock):
            source.recv.side_effect = BlockingIOError(errno.EAGAIN, 'retry')
        return handler

    def assert_reads(self, handler, size):
        handler._on_local_read()
        handler._on_remote_read(True)
        handler._local_sock.recv.assert_called_once_with(size)
        handler._remote_sock.recv.assert_called_once_with(size)

    def test_only_a_full_read_promotes_an_established_stream(self):
        handler = self.make_handler(local=True, active=False)
        handler._encryptor = None
        handler._write_to_sock = Mock()
        payloads = [b'short', b'x' * tcprelay.BUF_SIZE, b'tail']
        handler._local_sock.recv.side_effect = payloads
        for _ in payloads:
            handler._on_local_read()
        self.assertEqual(handler._local_sock.recv.call_args_list, [
            call(tcprelay.BUF_SIZE), call(tcprelay.BUF_SIZE), call(65536)])
        self.assertEqual(handler._write_to_sock.call_args_list, [
            call(data, handler._remote_sock) for data in payloads])

    def test_plain_streams_batch_in_both_directions(self):
        for local in (True, False):
            for obfs in ('plain', 'http_simple'):
                with self.subTest(local=local, obfs=obfs):
                    handler = self.make_handler(local, obfs=obfs)
                    self.assert_reads(handler, 65536)

    def test_managed_server_accepts_byte_string_method_names(self):
        handler = self.make_handler(protocol=b'auth_aes128_sha1', obfs=b'plain')
        handler._on_local_read()
        handler._local_sock.recv.assert_called_once_with(
            65536 + tcprelay.TCP_MSS)

    def test_quick_ack_only_for_partial_replies_on_bulk_target_socket(self):
        for local, active, size, expected in (
                (False, True, 1024, True), (False, True, 65536, False),
                (True, True, 1024, False), (False, False, 1024, False)):
            with self.subTest(local=local, active=active, size=size):
                handler = self.make_handler(local, active)
                handler._quickack = 12
                handler._encryptor = None
                sock = handler._remote_sock
                sock.recv.side_effect = [b'x' * size]
                handler._on_remote_read(True)
                if expected:
                    sock.setsockopt.assert_called_once_with(
                        socket.IPPROTO_TCP, 12, 1)
                else:
                    sock.setsockopt.assert_not_called()

    def test_unavailable_quick_ack_preserves_replies_and_avoids_retries(self):
        for option in (None, 12):
            with self.subTest(option=option):
                handler = self.make_handler()
                handler._quickack = option
                handler._encrypt_correct = False
                handler._write_to_sock = Mock()
                sock = handler._remote_sock
                sock.recv.side_effect = [b'short', b'tail']
                sock.setsockopt.side_effect = OSError(errno.ENOPROTOOPT, 'unsupported')
                handler._on_remote_read(True)
                handler._on_remote_read(True)
                self.assertEqual(sock.setsockopt.call_count, int(option is not None))
                self.assertEqual(handler._write_to_sock.call_args_list, [
                    call(b'short', handler._local_sock),
                    call(b'tail', handler._local_sock)])

    def test_auth_streams_allow_room_for_framing_on_encoded_side(self):
        for local in (True, False):
            for protocol in ('auth_aes128_sha1', 'auth_aes128_md5'):
                with self.subTest(local=local, protocol=protocol):
                    handler = self.make_handler(local, protocol=protocol)
                    plain, wire = handler._local_sock, handler._remote_sock
                    if not local:
                        plain, wire = wire, plain
                    # The plaintext reader peeks before selecting a frame size.
                    plain.recv.side_effect = [
                        b'x' * handler._recv_buffer_size,
                        BlockingIOError(errno.EAGAIN, 'retry')]
                    handler._on_local_read()
                    handler._on_remote_read(True)
                    plain.recv.assert_called_with(65536)
                    wire.recv.assert_called_once_with(65536 + tcprelay.TCP_MSS)

    def test_handshake_keeps_original_read_size(self):
        handler = self.make_handler()
        handler._stage = tcprelay.STAGE_INIT
        self.assert_reads(handler, tcprelay.BUF_SIZE)

    def test_limits_and_other_modes_keep_original_read_size(self):
        for options in ({'speed_limit_per_con': 16},
                        {'speed_limit_per_user': 16},
                        {'protocol': 'verify_deflate'},
                        {'obfs': 'http_post'}):
            with self.subTest(options=options):
                handler = self.make_handler(**options)
                self.assert_reads(handler, tcprelay.BUF_SIZE)

    def test_active_user_limit_changes_apply_to_each_direction(self):
        handler = self.make_handler(local=True)
        handler._server.speed_tester_u.return_value.update_limit(1)
        handler._on_local_read()
        handler._on_remote_read(True)
        handler._local_sock.recv.assert_called_once_with(tcprelay.BUF_SIZE)
        handler._remote_sock.recv.assert_called_once_with(65536)
        handler._server.speed_tester_u.return_value.update_limit(0)
        handler._server.speed_tester_d.return_value.update_limit(1)
        handler._on_local_read()
        handler._on_remote_read(True)
        handler._local_sock.recv.assert_called_with(65536)
        handler._remote_sock.recv.assert_called_with(tcprelay.BUF_SIZE)

    def test_protocol_overhead_keeps_the_selected_frame_size(self):
        handler = self.make_handler(protocol='auth_aes128_sha1')
        handler._get_read_size = Mock(return_value=1451)
        handler._on_remote_read(True)
        handler._remote_sock.recv.assert_called_once_with(1451)

    def test_udp_over_tcp_keeps_original_read_size(self):
        handler = self.make_handler()
        handler._remote_udp = True
        handler._on_local_read()
        handler._local_sock.recv.assert_called_once_with(tcprelay.BUF_SIZE)


if __name__ == '__main__':
    unittest.main()
