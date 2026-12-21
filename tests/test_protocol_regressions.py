"""Normal framing, configuration and interoperability regression cases."""
from __future__ import absolute_import, print_function

import os
import pickle
import struct
import sys
import unittest

if __name__ == '__main__':
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shadowsocks.obfsplugin import auth, auth_chain, http_simple, obfs_tls
from shadowsocks.ordereddict import OrderedDict


class Info(object):
    def __init__(self, **values):
        self.__dict__.update(values)


def tls_endpoint(client_id=None):
    endpoint = obfs_tls.tls_ticket_auth('tls1.2_ticket_auth')
    data = endpoint.init_data()
    if client_id is not None:
        data.client_id = client_id
    data.ticket_buf['example.org'] = b't' * 128
    endpoint.set_server_info(Info(data=data, key=b'functional-test-key',
                                 obfs_param='example.org', host='example.org',
                                 overhead=5))
    return endpoint


class ProtocolFramingTest(unittest.TestCase):
    def test_http_response_every_split(self):
        wire = http_simple.http_simple('http_simple').server_encode(b'payload')
        for split in range(len(wire) + 1):
            client = http_simple.http_simple('http_simple')
            output = client.client_decode(wire[:split])[0]
            output += client.client_decode(wire[split:])[0]
            self.assertEqual(output, b'payload', 'split=%d' % split)
            self.assertEqual(client.client_decode(b'later')[0], b'later')
            self.assertEqual(client.recv_buffer, b'')

    def test_http_custom_headers_text_and_bytes(self):
        for factory, method in [(http_simple.http_simple, 'http_simple'),
                                (http_simple.http_post, 'http_post')]:
            for param in ['example.org#X-First: 1\\nX-Second: 2',
                          b'example.org#X-First: 1\\nX-Second: 2']:
                client = factory(method)
                client.set_server_info(Info(iv=b'i' * 16, head_len=7, port=443,
                                            obfs_param=param, host='example.org'))
                wire = client.client_encode(b'p' * 80)
                self.assertTrue(b'X-First: 1\r\nX-Second: 2\r\n\r\n' in wire)
                server = factory(method)
                server.set_server_info(Info(obfs_param=''))
                self.assertEqual(server.server_decode(wire)[0], b'p' * 80)

    def test_tls_client_hello_every_split(self):
        client = tls_endpoint()
        hello = client.client_encode(b'payload')
        for split in range(len(hello) + 1):
            server = tls_endpoint()
            first = server.server_decode(hello[:split])
            second = server.server_decode(hello[split:])
            self.assertTrue(first[2] or second[2], 'split=%d' % split)
            self.assertEqual(server.client_id, client.server_info.data.client_id)

    def test_tls_server_flight_every_split_with_optional_ticket(self):
        for with_ticket in [False, True]:
            client = tls_endpoint()
            server = tls_endpoint()
            server.server_decode(client.client_encode(b'payload'))
            saved_randint = obfs_tls.random.randint
            try:
                obfs_tls.random.randint = lambda a, b: 0 if with_ticket else 1
                reply = server.server_encode(b'')
            finally:
                obfs_tls.random.randint = saved_randint
            for split in range(len(reply) + 1):
                receiver = tls_endpoint(client.server_info.data.client_id)
                receiver.client_encode(b'payload')
                first = receiver.client_decode(reply[:split])
                second = receiver.client_decode(reply[split:])
                self.assertEqual(first[0] + second[0], b'')
                self.assertTrue(first[1] or second[1], 'split=%d' % split)

    def test_tls_client_finished_and_data_one_byte_reads(self):
        client, server = tls_endpoint(), tls_endpoint()
        server.server_decode(client.client_encode(b'payload'))
        self.assertTrue(client.client_decode(server.server_encode(b''))[1])
        wire = client.client_encode(b'')
        output = b''
        for pos in range(len(wire)):
            output += server.server_decode(wire[pos:pos + 1])[0]
        self.assertEqual(output, b'payload')
        self.assertEqual(server.server_decode(client.client_encode(b'later'))[0],
                         b'later')

    def test_tls_coalesced_server_flight_and_application_data(self):
        client, server = tls_endpoint(), tls_endpoint()
        server.server_decode(client.client_encode(b'payload'))
        output, send_back = client.client_decode(server.server_encode(b'reply'))
        self.assertEqual(output, b'reply')
        self.assertTrue(send_back)
        self.assertEqual(server.server_decode(client.client_encode(b''))[0], b'payload')
        self.assertEqual(client.client_decode(server.server_encode(b'later'))[0], b'later')


class ProtocolParameterTest(unittest.TestCase):
    def endpoints(self, factory, method, parameter):
        client, server = factory(method), factory(method)
        uid = struct.pack('<I', 1234)
        client.set_server_info(Info(data=client.init_data(), protocol_param=parameter,
                                    key=b'local-master-key'))
        server.set_server_info(Info(data=server.init_data(), protocol_param='',
                                    key=b'local-master-key', recv_iv=b'i' * 16,
                                    users={uid: b'local:user:password'}))
        return client, server, uid

    def test_configured_aes_udp_users_roundtrip(self):
        for method, factory in [('auth_aes128_md5', auth.create_auth_aes128_md5),
                                ('auth_aes128_sha1', auth.create_auth_aes128_sha1)]:
            for parameter in ['1234:local:user:password', b'1234:local:user:password']:
                client, server, uid = self.endpoints(factory, method, parameter)
                packet = client.client_udp_pre_encrypt(b'payload')
                self.assertEqual(server.server_udp_post_decrypt(packet), (b'payload', uid))
                reply = server.server_udp_pre_encrypt(b'reply', uid)
                self.assertEqual(client.client_udp_post_decrypt(reply), b'reply')

    def test_chain_udp_uses_configured_password_at_cipher_boundary(self):
        # A boundary stub keeps this configuration test runnable when a system
        # OpenSSL provider does not offer the protocol's existing RC4 cipher.
        class CipherBoundary(object):
            def __init__(self, password, method):
                self.method = method

            def encrypt(self, payload):
                return payload

            def decrypt(self, payload):
                return payload

        original = auth_chain.encrypt.Encryptor
        auth_chain.encrypt.Encryptor = CipherBoundary
        try:
            for factory, method in [(auth_chain.create_auth_chain_a, 'auth_chain_a'),
                                    (auth_chain.create_auth_chain_b, 'auth_chain_b')]:
                client, server, uid = self.endpoints(factory, method, '1234:local:user:password')
                packet = client.client_udp_pre_encrypt(b'payload')
                self.assertEqual(client.user_key, b'local:user:password')
                self.assertEqual(server.server_udp_post_decrypt(packet), (b'payload', uid))
                reply = server.server_udp_pre_encrypt(b'reply', uid)
                self.assertEqual(client.client_udp_post_decrypt(reply), b'reply')
        finally:
            auth_chain.encrypt.Encryptor = original

    def test_invalid_configured_user_id_reports_configuration_error(self):
        client, server, uid = self.endpoints(auth.create_auth_aes128_sha1,
                                            'auth_aes128_sha1', 'not-a-number:password')
        self.assertRaises(ValueError, client.client_udp_pre_encrypt, b'payload')


class OrderedDictionaryTest(unittest.TestCase):
    def test_repr_recursive_repr_equality_and_views(self):
        first = OrderedDict([('a', 1), ('b', 2)])
        second = OrderedDict([('b', 2), ('a', 1)])
        self.assertFalse(first == second)
        self.assertTrue(first == OrderedDict(first))
        self.assertTrue(first == {'a': 1, 'b': 2})
        self.assertTrue("('a', 1)" in repr(first))
        keys, values, items = first.viewkeys(), first.viewvalues(), first.viewitems()
        first['c'] = 3
        self.assertEqual(list(keys), ['a', 'b', 'c'])
        self.assertEqual(list(values), [1, 2, 3])
        self.assertEqual(list(items), [('a', 1), ('b', 2), ('c', 3)])
        self.assertEqual(pickle.loads(pickle.dumps(first)), first)
        first['self'] = first
        self.assertTrue('...' in repr(first))


if __name__ == '__main__':
    unittest.main()
