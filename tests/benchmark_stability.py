"""Bounded mixed TCP/UDP soak with real JSON management and repeated updates.

Uses private loopback services and temporary configuration. Compare --baseline
with --fixed; results describe this controlled load, not arbitrary WAN speed.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading

from benchmark_relay import CLOCK, EchoService, RelayPair, available_port, recv_exact


def percentile(values, fraction):
    values = sorted(values)
    return values[min(len(values) - 1, int((len(values) - 1) * fraction))] if values else None


class ManagedPair(RelayPair):
    def __init__(self, root, interval):
        self.root = os.path.abspath(root)
        self.directory = tempfile.mkdtemp(prefix='ssr-managed-soak-')
        self.processes, self.logs = [], []
        self.server_port, self.local_port = available_port(), available_port()
        while self.server_port == self.local_port:
            self.local_port = available_port()
        self.user_file = Path(self.directory) / 'mudb.json'
        user = dict(port=18499, passwd='soak:user:password', u=0, d=0, enable=1,
                    transfer_enable=1 << 60, speed_limit_per_user=0)
        unused = dict(user, port=18500)
        self.flapping_user = dict(user, port=18501)
        self.user_file.write_text(json.dumps([user, unused, self.flapping_user]))
        (Path(self.directory) / 'userapiconfig.py').write_text(
            "API_INTERFACE='mudbjson'\nUPDATE_TIME=%r\nMUDB_FILE='mudb.json'\n"
            "SERVER_PUB_ADDR='127.0.0.1'\nBILLING_DURABLE=True\n" % interval)
        config = dict(server='127.0.0.1', server_port=self.server_port,
                      local_address='127.0.0.1', local_port=self.local_port,
                      password='soak-master-password', method='aes-128-cfb',
                      protocol='auth_aes128_sha1', protocol_param='', obfs='plain',
                      obfs_param='', timeout=300, udp_timeout=60, dns_ipv6=False,
                      fast_open=False, speed_limit_per_con=0, speed_limit_per_user=0,
                      forbidden_ip='', forbidden_port='', workers=1, verbose=-2,
                      additional_ports_only=True,
                      additional_ports={str(self.server_port): dict(
                          password='soak-master-password', protocol='auth_aes128_sha1',
                          protocol_param='64#', method='aes-128-cfb', obfs='plain')})
        (Path(self.directory) / 'user-config.json').write_text(json.dumps(config))
        config['protocol_param'] = '18499:soak:user:password'
        client_config = Path(self.directory) / 'client.json'
        client_config.write_text(json.dumps(config))
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', SSR_TEST_SOURCE=self.root)
        # Importing main preserves the temporary cwd; executing server.py would
        # deliberately chdir into the source checkout and modify its user data.
        bootstrap = "import os,sys;sys.path.insert(1,os.environ['SSR_TEST_SOURCE']);import server;server.main()"
        commands = [[sys.executable, '-B', '-c', bootstrap],
                    [sys.executable, '-B', str(Path(self.root) / 'shadowsocks/local.py'),
                     '-c', str(client_config)]]
        try:
            for index, command in enumerate(commands):
                log = open(Path(self.directory) / ('process-%s.log' % index), 'w+b')
                self.logs.append(log)
                self.processes.append(subprocess.Popen(command, cwd=self.directory, env=env,
                                                        stdout=log, stderr=subprocess.STDOUT))
            self._wait_ready()
            spec = importlib.util.spec_from_file_location('soak_json_store',
                                                          Path(self.root) / 'json_store.py')
            self.store = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(self.store)
        except BaseException:
            diagnostics = self.diagnostics()
            self.close()
            raise RuntimeError('managed relay startup failed: ' + diagnostics)

    def shutdown(self):
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
        for process in self.processes:
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        records = json.loads(self.user_file.read_text())
        journal = Path(str(self.user_file) + '.billing.sqlite3')
        result = dict(exit_codes=[process.returncode for process in self.processes],
                      journal_exists=journal.exists(),
                      saved_users=[dict(port=row['port'], u=row['u'], d=row['d']) for row in records])
        if journal.exists():
            import sqlite3
            connection = sqlite3.connect(str(journal))
            try:
                result['journal_waiting_rows'] = connection.execute('SELECT COUNT(*) FROM waiting').fetchone()[0]
                result['journal_batches'] = connection.execute('SELECT COUNT(*) FROM batches').fetchone()[0]
            finally:
                connection.close()
        return result


def resource_sample(processes):
    values = []
    for process in processes:
        directory = Path('/proc') / str(process.pid)
        try:
            status = dict(line.split(':', 1) for line in (directory / 'status').read_text().splitlines()
                          if ':' in line)
            values.append(dict(pid=process.pid, rss_kib=int(status['VmRSS'].split()[0]),
                               descriptors=len(list((directory / 'fd').iterdir()))))
        except (FileNotFoundError, KeyError):
            values.append(dict(pid=process.pid, exited=process.poll()))
    return values


def run_sample(root, duration, interval):
    echo = EchoService()
    try:
        pair = ManagedPair(root, interval)
    except BaseException:
        echo.close()
        raise
    stop = threading.Event()
    errors, latencies, resources = [], [], []
    tcp_results = [dict(bytes=0, replies=0, max_roundtrip_ms=0.0) for _ in range(2)]
    udp_result = dict(sent=0, received=0, duplicates=0, payload_bytes=0)
    edits = [0]
    deadline = CLOCK() + duration

    def tcp_worker(index):
        payload = bytes([index + 1]) * 65536
        try:
            with pair.connect(echo.port) as stream:
                while CLOCK() < deadline and not stop.is_set():
                    before = CLOCK()
                    stream.sendall(payload)
                    if recv_exact(stream, len(payload)) != payload:
                        raise IOError('sustained TCP payload mismatch')
                    result = tcp_results[index]
                    result['bytes'] += len(payload)
                    result['replies'] += 1
                    result['max_roundtrip_ms'] = max(result['max_roundtrip_ms'], (CLOCK() - before) * 1000)
        except BaseException as error:
            errors.append('TCP%s: %r' % (index, error))
            stop.set()

    def udp_worker():
        header = b'\x00\x00\x00\x01' + socket.inet_aton('127.0.0.1') + struct.pack('>H', echo.port)
        padding = b'u' * 1196
        pending, received = set(), set()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
            stream.setblocking(False)
            try:
                while (CLOCK() < deadline or pending) and not stop.is_set():
                    while CLOCK() < deadline and len(pending) < 16:
                        sequence = udp_result['sent']
                        stream.sendto(header + struct.pack('>I', sequence) + padding,
                                      ('127.0.0.1', pair.local_port))
                        pending.add(sequence)
                        udp_result['sent'] += 1
                    if CLOCK() > deadline + 5:
                        raise IOError('sustained UDP drain timeout')
                    if not select.select([stream], [], [], .1)[0]:
                        continue
                    data, address = stream.recvfrom(65535)
                    if len(data) != 1210 or data[:10] != header or data[14:] != padding:
                        raise IOError('sustained UDP payload mismatch')
                    sequence = struct.unpack('>I', data[10:14])[0]
                    if sequence in received:
                        udp_result['duplicates'] += 1
                    else:
                        if sequence not in pending:
                            raise IOError('unexpected sustained UDP sequence')
                        pending.remove(sequence)
                        received.add(sequence)
                        udp_result['received'] += 1
                        udp_result['payload_bytes'] += 1200
            except BaseException as error:
                errors.append('UDP: %r' % error)
                stop.set()

    def latency_worker():
        try:
            while CLOCK() < deadline and not stop.is_set():
                start = CLOCK()
                with pair.connect(echo.port) as stream:
                    stream.sendall(b'ping')
                    if recv_exact(stream, 4) != b'ping':
                        raise IOError('connection payload mismatch')
                latencies.append((CLOCK() - start) * 1000)
                stop.wait(.1)
        except BaseException as error:
            errors.append('latency: %r' % error)
            stop.set()

    def management_worker():
        try:
            while CLOCK() < deadline and not stop.wait(.5):
                with pair.store.transaction(str(pair.user_file)) as rows:
                    for row in rows:
                        if row['port'] == 18500:
                            row['speed_limit_per_user'] = 0 if edits[0] % 2 else 1024
                    # Exercise unrelated account lifecycle changes while the
                    # active user's TCP/UDP traffic and new connections run.
                    rows[:] = [row for row in rows if row['port'] != 18501]
                    if edits[0] % 2:
                        rows.append(dict(pair.flapping_user))
                edits[0] += 1
        except BaseException as error:
            errors.append('management: %r' % error)
            stop.set()

    threads = [threading.Thread(target=tcp_worker, args=(index,), daemon=True) for index in range(2)]
    threads += [threading.Thread(target=target, daemon=True)
                for target in (udp_worker, latency_worker, management_worker)]
    started = CLOCK()
    shutdown = None
    diagnostics = ''
    try:
        for thread in threads:
            thread.start()
        while CLOCK() < deadline and not stop.wait(1):
            resources.append(dict(seconds=CLOCK() - started, processes=resource_sample(pair.processes)))
            if any(process.poll() is not None for process in pair.processes):
                errors.append('relay process exited during sustained transfer')
                stop.set()
        for thread in threads:
            thread.join(20)
        if any(thread.is_alive() for thread in threads):
            errors.append('sustained worker failed to stop')
        shutdown = pair.shutdown()
        if shutdown['exit_codes'][0] != 0:
            errors.append('management server failed final shutdown/flush')
        if shutdown.get('journal_waiting_rows', 0) or shutdown.get('journal_batches', 0):
            errors.append('billing journal retained pending traffic after clean shutdown')
        if any(row['u'] or row['d'] for row in shutdown['saved_users'] if row['port'] != 18499):
            errors.append('unrelated account inherited active user traffic')
        diagnostics = pair.diagnostics()
    finally:
        stop.set()
        pair.close()
        echo.close()
    result = dict(root=os.path.abspath(root), duration_seconds=duration,
                  management_interval=interval, management_edits=edits[0],
                  unrelated_account_churn=True,
                  tcp=tcp_results, udp=udp_result, latency_ms=latencies,
                  latency_p50_ms=percentile(latencies, .5), latency_p95_ms=percentile(latencies, .95),
                  latency_p99_ms=percentile(latencies, .99), resources=resources,
                  shutdown=shutdown, errors=errors,
                  tcp_mib_per_second=sum(record['bytes'] for record in tcp_results) / duration / 1024 ** 2,
                  udp_mib_per_second=udp_result['payload_bytes'] / duration / 1024 ** 2,
                  diagnostics=diagnostics)
    if udp_result['sent'] != udp_result['received'] or udp_result['duplicates']:
        result['errors'].append('UDP loss or duplication')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', required=True)
    parser.add_argument('--fixed', default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--seconds', type=float, default=60)
    parser.add_argument('--management-interval', type=float, default=.2)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    if args.rounds < 1 or args.seconds <= 0 or args.management_interval <= 0:
        parser.error('rounds, seconds and management interval must be positive')
    result = dict(python=sys.version, rounds=args.rounds, samples=[])
    for round_number in range(1, args.rounds + 1):
        versions = [('baseline', args.baseline), ('fixed', args.fixed)]
        if round_number % 2 == 0:
            versions.reverse()
        for label, root in versions:
            sample = run_sample(root, args.seconds, args.management_interval)
            sample.update(label=label, round=round_number)
            result['samples'].append(sample)
            Path(args.output).write_text(json.dumps(result, indent=2) + '\n')
            print(json.dumps({key: sample[key] for key in ('label', 'round', 'tcp_mib_per_second',
                                                         'udp_mib_per_second', 'latency_p95_ms', 'errors')}), flush=True)
            if sample['errors']:
                raise SystemExit(1)


if __name__ == '__main__':
    main()
