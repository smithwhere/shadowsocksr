import ctypes.util
import errno
import os
import sys
import unittest

if __name__ == '__main__':
    tests_dir = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, os.path.dirname(tests_dir))

import importloader
from shadowsocks.common import IPNetwork
from shadowsocks.crypto import util
from shadowsocks.lru_cache import LRUCache
from shadowsocks.ordereddict import OrderedDict


class PythonCompatibilityTest(unittest.TestCase):
    def test_lru_mapping_methods(self):
        cache = LRUCache()
        cache.update([('a', 1), ('b', 2)])
        self.assertEqual(cache.first(), 'a')
        self.assertEqual(cache.get('a'), 1)
        self.assertEqual(cache.first(), 'b')
        self.assertEqual(cache.pop('b'), 2)
        self.assertEqual(len(cache), 1)

    def test_bundled_ordered_dict_update(self):
        mapping = OrderedDict([('a', 1), ('b', 2)])
        mapping.update([('a', 3), ('c', 4)])
        self.assertEqual(mapping.items(), [('a', 3), ('b', 2), ('c', 4)])

    def test_config_fallback(self):
        module = importloader.loads(['_ssr_missing_config_', 'switchrule'])
        self.assertEqual(module.__name__, 'switchrule')

    def test_network_without_prefix(self):
        network = IPNetwork('127.0.0.1,0.0.0.0,')
        self.assertTrue('127.0.0.1' in network)
        self.assertTrue('0.0.0.0' in network)
        self.assertFalse('127.0.0.2' in network)

    def test_missing_library_alias(self):
        if os.name == 'nt':
            return  # Windows uses a separate lookup function.

        def lookup(name):
            if name == 'example':
                return 'libexample.so'
            if name == 'restricted':
                raise OSError(errno.EACCES, name)
            raise IOError(errno.ENOENT, name)

        class Library(object):
            def __init__(self, path):
                self.symbol = path

        original_lookup, original_cdll = ctypes.util.find_library, ctypes.CDLL
        try:
            ctypes.util.find_library = lookup
            ctypes.CDLL = Library
            library = util.find_library('example', 'symbol', 'example')
            self.assertEqual(library.symbol, 'libexample.so')
            self.assertRaises(OSError, util.find_library, 'restricted',
                              'symbol', 'restricted')
        finally:
            ctypes.util.find_library = original_lookup
            ctypes.CDLL = original_cdll


if __name__ == '__main__':
    unittest.main()
