#!/usr/bin/env python

# Copyright (c) 2014 clowwindy
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

from __future__ import absolute_import, division, print_function, \
    with_statement

# Keep the legacy import path and bytes-keyed registry, while sharing the
# maintained native binding and its context ownership rules.
from shadowsocks.crypto.openssl import OpenSSLCrypto, load_openssl, load_cipher

__all__ = ['ciphers']


class CtypesCrypto(OpenSSLCrypto):
    pass


ciphers = {
    b'aes-128-cfb': (16, 16, CtypesCrypto),
    b'aes-192-cfb': (24, 16, CtypesCrypto),
    b'aes-256-cfb': (32, 16, CtypesCrypto),
    b'aes-128-ofb': (16, 16, CtypesCrypto),
    b'aes-192-ofb': (24, 16, CtypesCrypto),
    b'aes-256-ofb': (32, 16, CtypesCrypto),
    b'aes-128-ctr': (16, 16, CtypesCrypto),
    b'aes-192-ctr': (24, 16, CtypesCrypto),
    b'aes-256-ctr': (32, 16, CtypesCrypto),
    b'aes-128-cfb8': (16, 16, CtypesCrypto),
    b'aes-192-cfb8': (24, 16, CtypesCrypto),
    b'aes-256-cfb8': (32, 16, CtypesCrypto),
    b'aes-128-cfb1': (16, 16, CtypesCrypto),
    b'aes-192-cfb1': (24, 16, CtypesCrypto),
    b'aes-256-cfb1': (32, 16, CtypesCrypto),
    b'bf-cfb': (16, 8, CtypesCrypto),
    b'camellia-128-cfb': (16, 16, CtypesCrypto),
    b'camellia-192-cfb': (24, 16, CtypesCrypto),
    b'camellia-256-cfb': (32, 16, CtypesCrypto),
    b'cast5-cfb': (16, 8, CtypesCrypto),
    b'des-cfb': (8, 8, CtypesCrypto),
    b'idea-cfb': (16, 8, CtypesCrypto),
    b'rc2-cfb': (16, 8, CtypesCrypto),
    b'rc4': (16, 0, CtypesCrypto),
    b'seed-cfb': (16, 16, CtypesCrypto),
}


def run_method(method):
    from shadowsocks.crypto import util

    cipher = CtypesCrypto(method, b'k' * 32, b'i' * 16, 1)
    decipher = CtypesCrypto(method, b'k' * 32, b'i' * 16, 0)

    util.run_cipher(cipher, decipher)


def test_aes_128_cfb():
    run_method(b'aes-128-cfb')


def test_aes_256_cfb():
    run_method(b'aes-256-cfb')


def test_aes_128_cfb8():
    run_method(b'aes-128-cfb8')


def test_aes_256_ofb():
    run_method(b'aes-256-ofb')


def test_aes_256_ctr():
    run_method(b'aes-256-ctr')


def test_bf_cfb():
    run_method(b'bf-cfb')


def test_rc4():
    run_method(b'rc4')


if __name__ == '__main__':
    test_aes_128_cfb()
