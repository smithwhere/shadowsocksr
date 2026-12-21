"""Native-library lifecycle regressions; no cipher implementation changes."""
from __future__ import absolute_import, print_function

import gc
import os
import subprocess
import sys
import unittest

if __name__ == '__main__':
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shadowsocks.crypto import openssl, ctypes_openssl


class FakeLibrary(object):
    def __init__(self, initialize=0):
        self.initialize = initialize
        self.freed = []

    def EVP_get_cipherbyname(self, name):
        return 1

    def EVP_CIPHER_CTX_new(self):
        return 123

    def EVP_CipherInit_ex(self, *args):
        return self.initialize

    def EVP_CIPHER_CTX_reset(self, ctx):
        pass

    def EVP_CIPHER_CTX_free(self, ctx):
        self.freed.append(ctx)

    def EVP_CipherUpdate(self, *args):
        return 0


class NativeLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.saved = openssl.loaded, openssl.libcrypto
        self.library = FakeLibrary()
        openssl.loaded, openssl.libcrypto = True, self.library

    def tearDown(self):
        gc.collect()
        openssl.loaded, openssl.libcrypto = self.saved

    def test_failed_initialization_frees_context_once(self):
        self.assertRaises(Exception, openssl.OpenSSLCrypto,
                          'aes-256-cfb', b'k' * 32, b'i' * 16, 1)
        gc.collect()
        self.assertEqual(self.library.freed, [123])

    def test_repeated_cleanup_and_destructor_are_idempotent(self):
        self.library.initialize = 1
        cipher = openssl.OpenSSLCrypto('aes-256-cfb', b'k' * 32, b'i' * 16, 1)
        cipher.clean()
        cipher.clean()
        del cipher
        gc.collect()
        self.assertEqual(self.library.freed, [123])

    def test_update_failure_is_reported(self):
        self.library.initialize = 1
        cipher = openssl.OpenSSLCrypto('aes-256-cfb', b'k' * 32, b'i' * 16, 1)
        try:
            self.assertRaises(RuntimeError, cipher.update, b'payload')
        finally:
            cipher.clean()

    def test_closed_context_is_not_used(self):
        self.library.initialize = 1
        cipher = openssl.OpenSSLCrypto('aes-256-cfb', b'k' * 32, b'i' * 16, 1)
        cipher.clean()
        self.assertRaises(RuntimeError, cipher.update, b'payload')


class NativeIntegrationTest(unittest.TestCase):
    def test_active_and_legacy_adapter_roundtrip(self):
        payload = b'functional interoperability\x00' * 300
        for factory, method in [(openssl.OpenSSLCrypto, 'aes-256-cfb'),
                                (ctypes_openssl.CtypesCrypto, b'aes-256-cfb')]:
            cipher = factory(method, b'k' * 32, b'i' * 16, 1)
            decipher = factory(method, b'k' * 32, b'i' * 16, 0)
            try:
                wire = cipher.update(payload[:13]) + cipher.update(payload[13:])
                plain = decipher.update(wire[:2049]) + decipher.update(wire[2049:])
                self.assertEqual(plain, payload)
            finally:
                cipher.clean()
                decipher.clean()

    def test_unavailable_algorithm_exits_without_native_crash(self):
        # Availability depends on the installed provider. Either normal success
        # or a handled initialization error is valid; a signal/crash is not.
        code = """from shadowsocks.crypto.openssl import OpenSSLCrypto
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
except ImportError:
    pass
try:
    cipher = OpenSSLCrypto('rc4', b'k' * 16, b'', 1)
    cipher.clean()
except Exception as exc:
    print(str(exc))
"""
        process = subprocess.Popen([sys.executable, '-B', '-c', code],
                                   cwd=os.path.dirname(os.path.dirname(__file__)),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = process.communicate()
        self.assertEqual(process.returncode, 0, repr((stdout, stderr)))


if __name__ == '__main__':
    unittest.main()
