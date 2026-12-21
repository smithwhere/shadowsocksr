"""Cancellation remains effective while a DNS completion batch is running."""

import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shadowsocks import asyncdns


class PendingResolver(asyncdns.DNSResolver):
    def _parse_resolv(self):
        self._servers = [('127.0.0.1', 53)]

    def _parse_hosts(self):
        self._hosts = {}

    def _send_req(self, hostname, qtype):
        pass


class DNSDispatchCancellationTests(unittest.TestCase):
    def setUp(self):
        self.resolver = PendingResolver()
        self.addCleanup(self.resolver.close)

    def test_first_waiter_can_cancel_later_waiter_in_same_completion(self):
        calls = []

        def later(result, error):
            calls.append('later')

        def first(result, error):
            calls.append('first')
            self.resolver.remove_callback(later)

        self.resolver.resolve(b'batch.example', first)
        self.resolver.resolve(b'batch.example', later)
        self.resolver._call_callback(b'batch.example', '127.0.0.1')
        self.assertEqual(calls, ['first'])

    def test_cancel_then_reregister_keeps_only_the_new_request(self):
        calls = []

        def later(result, error):
            calls.append(result[1])

        def first(result, error):
            self.resolver.remove_callback(later)
            self.resolver.resolve(b'batch.example', later)

        self.resolver.resolve(b'batch.example', first)
        self.resolver.resolve(b'batch.example', later)
        self.resolver._call_callback(b'batch.example', '192.0.2.1')
        self.assertEqual(calls, [])
        self.resolver._call_callback(b'batch.example', '192.0.2.2')
        self.assertEqual(calls, ['192.0.2.2'])

    def test_close_inside_completion_cancels_the_rest_of_the_batch(self):
        calls = []

        def first(result, error):
            calls.append('first')
            self.resolver.close()

        self.resolver.resolve(b'batch.example', first)
        self.resolver.resolve(b'batch.example', lambda result, error: calls.append('later'))
        self.resolver._call_callback(b'batch.example', '127.0.0.1')
        self.assertEqual(calls, ['first'])

    def test_nested_completion_can_cancel_an_outer_pending_waiter(self):
        calls = []

        def outer_later(result, error):
            calls.append('outer-later')

        def nested(result, error):
            calls.append('nested')
            self.resolver.remove_callback(outer_later)

        def outer_first(result, error):
            calls.append('outer-first')
            self.resolver.resolve(b'nested.example', nested)
            self.resolver._call_callback(b'nested.example', '192.0.2.2')

        self.resolver.resolve(b'outer.example', outer_first)
        self.resolver.resolve(b'outer.example', outer_later)
        self.resolver._call_callback(b'outer.example', '192.0.2.1')
        self.assertEqual(calls, ['outer-first', 'nested'])

    def test_cancellation_does_not_leak_into_a_later_completion(self):
        calls = []

        def later(result, error):
            calls.append(result[0])

        def first(result, error):
            self.resolver.remove_callback(later)

        self.resolver.resolve(b'cancelled.example', first)
        self.resolver.resolve(b'cancelled.example', later)
        self.resolver._call_callback(b'cancelled.example', '192.0.2.1')
        self.resolver.resolve(b'fresh.example', later)
        self.resolver._call_callback(b'fresh.example', '192.0.2.2')
        self.assertEqual(calls, [b'fresh.example'])


if __name__ == '__main__':
    unittest.main()
