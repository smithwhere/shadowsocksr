"""Repeatable loopback checks and before/after relay benchmarks (Python 3).

Runs real client/server entrypoints against private TCP/UDP echo sockets. It
does not change host networking or require external services. Reported TCP
MiB/s is echoed application payload divided by elapsed time, not link speed.
Use --baseline to alternate baseline/fixed order and reduce order bias.
"""
from __future__ import absolute_import, print_function

import hashlib
import json
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


CLOCK = getattr(time, 'perf_counter', time.time)
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def recv_exact(sock, length):
    chunks = []
    remaining = length
    while remaining:
        data = sock.recv(remaining)
        if not data:
            raise IOError('unexpected EOF with %d bytes remaining' % remaining)
        chunks.append(data)
        remaining -= len(data)
    return b''.join(chunks)


def available_port():
    for attempt in range(20):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp.bind(('127.0.0.1', 0))
            port = tcp.getsockname()[1]
            udp.bind(('127.0.0.1', port))
            return port
        except socket.error:
            pass
        finally:
            tcp.close()
            udp.close()
    raise IOError('could not allocate a private test port')


class EchoService(object):
    def __init__(self):
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(('127.0.0.1', 0))
        self.port = self.tcp.getsockname()[1]
        self.tcp.listen(64)
        self.tcp.settimeout(0.1)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(('127.0.0.1', self.port))
        self.udp.settimeout(0.1)
        self.stopped = threading.Event()
        self.threads = []
        self._start(self._accept)
        self._start(self._datagrams)

    def _start(self, target, args=()):
        thread = threading.Thread(target=target, args=args)
        thread.daemon = True
        self.threads.append(thread)
        thread.start()

    def _accept(self):
        while not self.stopped.is_set():
            try:
                connection, address = self.tcp.accept()
                self._start(self._stream, (connection,))
            except socket.timeout:
                pass
            except socket.error:
                return

    def _stream(self, connection):
        connection.settimeout(1)
        try:
            while not self.stopped.is_set():
                try:
                    data = connection.recv(65536)
                except socket.timeout:
                    continue
                if not data:
                    return
                connection.sendall(data)
        except socket.error:
            pass
        finally:
            connection.close()

    def _datagrams(self):
        while not self.stopped.is_set():
            try:
                data, address = self.udp.recvfrom(65535)
                self.udp.sendto(data, address)
            except socket.timeout:
                pass
            except socket.error:
                return

    def close(self):
        self.stopped.set()
        self.tcp.close()
        self.udp.close()
        for thread in self.threads:
            thread.join(2)


class RelayPair(object):
    def __init__(self, root=REPO_ROOT, protocol='origin', obfs='plain',
                 client_param='', server_param='', python=None, server_root=None):
        self.root = os.path.abspath(root)
        self.directory = tempfile.mkdtemp(prefix='ssr-loopback-')
        self.processes = []
        self.logs = []
        self.server_port = available_port()
        self.local_port = available_port()
        while self.local_port == self.server_port:
            self.local_port = available_port()
        config = dict(server='127.0.0.1', server_port=self.server_port,
                      local_address='127.0.0.1', local_port=self.local_port,
                      password='loopback-verification-only', method='aes-128-cfb',
                      protocol=protocol, obfs=obfs, obfs_param='', timeout=300,
                      udp_timeout=60, dns_ipv6=False, fast_open=False,
                      speed_limit_per_con=0, speed_limit_per_user=0,
                      forbidden_ip='', forbidden_port='', workers=1, verbose=-2)
        env = os.environ.copy()
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        try:
            for entry, parameter in [('server.py', server_param),
                                     ('local.py', client_param)]:
                config['protocol_param'] = parameter
                filename = os.path.join(self.directory, entry + '.json')
                with open(filename, 'w') as output:
                    json.dump(config, output)
                logfile = open(os.path.join(self.directory, entry + '.log'), 'w+b')
                self.logs.append(logfile)
                source_root = os.path.abspath(server_root) if server_root and entry == 'server.py' else self.root
                process = subprocess.Popen(
                    [python or sys.executable, '-B', os.path.join(source_root, 'shadowsocks', entry),
                     '-c', filename], cwd=self.directory, env=env,
                    stdout=logfile, stderr=subprocess.STDOUT)
                self.processes.append(process)
            self._wait_ready()
        except Exception:
            diagnostics = self.diagnostics()
            self.close()
            raise RuntimeError('relay startup failed: ' + diagnostics)

    def _wait_ready(self):
        deadline = CLOCK() + 10
        pending = set([self.server_port, self.local_port])
        while pending and CLOCK() < deadline:
            for process in self.processes:
                if process.poll() is not None:
                    raise RuntimeError('relay exited with %s' % process.returncode)
            for port in list(pending):
                try:
                    sock = socket.create_connection(('127.0.0.1', port), 0.2)
                    sock.close()
                    pending.remove(port)
                except socket.error:
                    pass
            if pending:
                time.sleep(0.01)
        if pending:
            raise RuntimeError('relay readiness timeout')

    def diagnostics(self):
        chunks = []
        for logfile in self.logs:
            logfile.flush()
            logfile.seek(0)
            chunks.append(logfile.read().decode('utf-8', 'replace'))
        return '\n'.join(chunks)

    def close(self):
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
        deadline = CLOCK() + 3
        while CLOCK() < deadline and any(p.poll() is None for p in self.processes):
            time.sleep(0.01)
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait()
        for logfile in self.logs:
            logfile.close()
        self.logs = []
        shutil.rmtree(self.directory)

    def connect(self, target_port, fragmented=False, coalesced=False):
        sock = socket.create_connection(('127.0.0.1', self.local_port), 10)
        sock.settimeout(15)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        greeting = b'\x05\x01\x00'
        request = b'\x05\x01\x00\x01' + socket.inet_aton('127.0.0.1')
        request += struct.pack('>H', target_port)
        try:
            if coalesced:
                sock.sendall(greeting + request + b'coalesced')
            elif fragmented:
                for pos in range(len(greeting)):
                    sock.sendall(greeting[pos:pos + 1])
                    time.sleep(0.002)
            else:
                sock.sendall(greeting)
            if recv_exact(sock, 2) != b'\x05\x00':
                raise IOError('SOCKS greeting rejected')
            if not coalesced:
                if fragmented:
                    for pos in range(len(request)):
                        sock.sendall(request[pos:pos + 1])
                        time.sleep(0.002)
                else:
                    sock.sendall(request)
            reply = recv_exact(sock, 4)
            if reply[:2] != b'\x05\x00':
                raise IOError('SOCKS request rejected: %r' % reply)
            if reply[3:4] == b'\x01':
                recv_exact(sock, 6)
            elif reply[3:4] == b'\x04':
                recv_exact(sock, 18)
            else:
                raise IOError('unexpected SOCKS response address')
            if coalesced and recv_exact(sock, 9) != b'coalesced':
                raise IOError('coalesced payload was not preserved')
            return sock
        except Exception:
            sock.close()
            raise


def tcp_transfer(pair, target_port, byte_count, concurrency=1):
    chunk = b'0123456789abcdef' * 4096
    expected = hashlib.sha256()
    for offset in range(0, byte_count, len(chunk)):
        expected.update(chunk[:min(len(chunk), byte_count - offset)])
    expected_digest = expected.digest()
    ready = threading.Event()
    errors = []
    sockets = [pair.connect(target_port) for index in range(concurrency)]
    # Ensure every route is connected before timing the sustained transfer.
    for sock in sockets:
        sock.sendall(b'warmup')
        if recv_exact(sock, 6) != b'warmup':
            raise IOError('TCP warmup failed')

    def receive(sock):
        ready.wait()
        remaining = byte_count
        digest = hashlib.sha256()
        try:
            while remaining:
                data = sock.recv(min(65536, remaining))
                if not data:
                    raise IOError('TCP transfer ended early')
                digest.update(data)
                remaining -= len(data)
            if digest.digest() != expected_digest:
                raise IOError('TCP payload mismatch')
        except Exception as exc:
            errors.append(repr(exc))

    def send(sock):
        ready.wait()
        try:
            for offset in range(0, byte_count, len(chunk)):
                sock.sendall(chunk[:min(len(chunk), byte_count - offset)])
        except Exception as exc:
            errors.append(repr(exc))

    threads = []
    for sock in sockets:
        for function in [receive, send]:
            thread = threading.Thread(target=function, args=(sock,))
            thread.daemon = True
            threads.append(thread)
            thread.start()
    start = CLOCK()
    ready.set()
    for thread in threads:
        thread.join(40)
    elapsed = CLOCK() - start
    for sock in sockets:
        sock.close()
    if errors or any(thread.is_alive() for thread in threads):
        raise IOError('TCP transfer failed: %r' % errors)
    return {'bytes': byte_count * concurrency, 'seconds': elapsed,
            'mib_per_second': byte_count * concurrency / elapsed / (1024 ** 2),
            'connections': concurrency, 'payload_verified': True}


def connection_latency(pair, target_port, count=20):
    latencies = []
    for index in range(count):
        start = CLOCK()
        sock = pair.connect(target_port)
        try:
            sock.sendall(b'ping')
            if recv_exact(sock, 4) != b'ping':
                raise IOError('latency payload mismatch')
        finally:
            sock.close()
        latencies.append((CLOCK() - start) * 1000)
    return latencies


def udp_transfer(pair, target_port, count=4000, window=16, payload_size=1200):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    header = b'\x00\x00\x00\x01' + socket.inet_aton('127.0.0.1')
    header += struct.pack('>H', target_port)
    padding = b'u' * (payload_size - 4)
    received, sent = set(), 0
    pending = set()
    start = CLOCK()
    deadline = start + 10
    duplicates = 0
    try:
        while len(received) < count:
            while sent < count and len(pending) < window:
                sock.sendto(header + struct.pack('>I', sent) + padding,
                            ('127.0.0.1', pair.local_port))
                pending.add(sent)
                sent += 1
            if CLOCK() > deadline:
                raise IOError('UDP timeout: sent %d, received %d' % (sent, len(received)))
            readable, unused_w, unused_x = select.select([sock], [], [], 0.1)
            if not readable:
                continue
            data, address = sock.recvfrom(65535)
            if len(data) != len(header) + payload_size or data[:10] != header:
                raise IOError('UDP address or length mismatch')
            sequence = struct.unpack('>I', data[10:14])[0]
            if data[14:] != padding or sequence >= sent:
                raise IOError('UDP payload mismatch')
            if sequence in received:
                duplicates += 1
            else:
                received.add(sequence)
                pending.remove(sequence)
                deadline = CLOCK() + 10
        elapsed = CLOCK() - start
        return {'packets': count, 'payload_bytes': count * payload_size,
                'seconds': elapsed, 'mib_per_second': count * payload_size / elapsed / (1024 ** 2),
                'packets_per_second': count / elapsed, 'duplicates': duplicates,
                'lost': count - len(received), 'payload_verified': True}
    finally:
        sock.close()


def benchmark(root, echo, protocol, obfs, mib, udp_count, latency_count=20,
              client_param='', server_param=''):
    pair = RelayPair(root=root, protocol=protocol, obfs=obfs,
                     client_param=client_param, server_param=server_param)
    try:
        result = {'root': os.path.abspath(root), 'protocol': protocol, 'obfs': obfs}
        result['tcp_single'] = tcp_transfer(pair, echo.port, mib * 1024 ** 2)
        result['tcp_four'] = tcp_transfer(pair, echo.port, mib * 1024 ** 2, 4)
        result['latency_ms'] = connection_latency(pair, echo.port, latency_count)
        if obfs == 'plain':
            result['udp'] = udp_transfer(pair, echo.port, udp_count)
        return result
    except Exception as exc:
        raise RuntimeError('%s\n%s' % (exc, pair.diagnostics()))
    finally:
        pair.close()


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline')
    parser.add_argument('--fixed', default=REPO_ROOT)
    parser.add_argument('--rounds', type=int, default=7)
    parser.add_argument('--mib', type=int, default=32)
    parser.add_argument('--udp-packets', type=int, default=8000)
    parser.add_argument('--latency-samples', type=int, default=20)
    parser.add_argument('--case', action='append', choices=['plain', 'auth', 'shared', 'http', 'tls'])
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    cases = {'plain': ('origin', 'plain', '', ''),
             'auth': ('auth_aes128_sha1', 'plain', '', ''),
             'shared': ('auth_aes128_sha1', 'plain', '1234:benchmark-user',
                        '64#1234:benchmark-user'),
             'http': ('origin', 'http_simple', '', ''),
             'tls': ('origin', 'tls1.2_ticket_auth', '', '')}
    output = {'python': sys.version, 'platform': sys.platform, 'method': 'aes-128-cfb',
              'mib_per_stream': args.mib, 'rounds': args.rounds,
              'latency_samples_per_pair': args.latency_samples,
              'udp_payload_size': 1200, 'udp_window': 16, 'samples': []}
    echo = EchoService()
    try:
        for case in args.case or ['plain', 'auth', 'http', 'tls']:
            protocol, obfs, client_param, server_param = cases[case]
            for round_index in range(args.rounds):
                roots = [('fixed', args.fixed)]
                if args.baseline:
                    roots.insert(0, ('baseline', args.baseline))
                if round_index % 2:
                    roots.reverse()
                for label, root in roots:
                    sample = benchmark(root, echo, protocol, obfs, args.mib,
                                       args.udp_packets, args.latency_samples,
                                       client_param, server_param)
                    sample.update(label=label, case=case, round=round_index + 1)
                    output['samples'].append(sample)
                    with open(args.output, 'w') as stream:
                        json.dump(output, stream, indent=2, sort_keys=True)
                    print('%s round=%d %s TCP=%.2f MiB/s four=%.2f MiB/s' %
                          (case, round_index + 1, label, sample['tcp_single']['mib_per_second'],
                           sample['tcp_four']['mib_per_second']))
                    sys.stdout.flush()
    finally:
        echo.close()


if __name__ == '__main__':
    main()
