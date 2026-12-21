"""Real client/server loopback checks using the shipped entrypoints."""
from __future__ import absolute_import

import unittest

from benchmark_relay import EchoService, RelayPair, recv_exact, tcp_transfer, udp_transfer


class RelayIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.echo = EchoService()

    def tearDown(self):
        self.echo.close()

    def check_pair(self, protocol='origin', obfs='plain', client_param='', server_param=''):
        pair = RelayPair(protocol=protocol, obfs=obfs,
                         client_param=client_param, server_param=server_param)
        try:
            for fragmented, coalesced in [(False, False), (True, False), (False, True)]:
                sock = pair.connect(self.echo.port, fragmented=fragmented, coalesced=coalesced)
                try:
                    sock.sendall(b'loopback-payload')
                    self.assertEqual(recv_exact(sock, 16), b'loopback-payload')
                finally:
                    sock.close()
            self.assertTrue(tcp_transfer(pair, self.echo.port, 1024 ** 2, 2)['payload_verified'])
            result = udp_transfer(pair, self.echo.port, 128)
            self.assertEqual(result['lost'], 0)
            self.assertEqual(result['duplicates'], 0)
        except Exception:
            print(pair.diagnostics())
            raise
        finally:
            pair.close()

    def test_plain_tcp_udp(self):
        self.check_pair()

    def test_http_simple_tcp_udp(self):
        self.check_pair(obfs='http_simple')

    def test_tls_ticket_tcp_udp(self):
        self.check_pair(obfs='tls1.2_ticket_auth')

    def test_configured_multi_user_aes_sha1_tcp_udp(self):
        self.check_pair(protocol='auth_aes128_sha1', client_param='1234:local:user:password',
                        server_param='64#1234:local:user:password')

    def test_configured_multi_user_aes_md5_tcp_udp(self):
        self.check_pair(protocol='auth_aes128_md5', client_param='1234:local:user:password',
                        server_param='64#1234:local:user:password')


if __name__ == '__main__':
    unittest.main()
