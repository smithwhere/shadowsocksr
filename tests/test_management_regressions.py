# -*- coding: utf-8 -*-
"""Isolated management regressions; no live database or service is required."""

from __future__ import with_statement

import copy
import errno
import json
import multiprocessing
import os
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import configloader
import db_transfer
import mujson_mgr
import json_store
import server_pool
from shadowsocks import eventloop, manager


PORT = 18388


class Namespace(object):
    def __init__(self, **values):
        self.__dict__.update(values)


class ManagementTestCase(unittest.TestCase):
    def setUp(self):
        self.saved = []
        self.tempdir = tempfile.mkdtemp(prefix='ssr-management-')
        self.old_db_instance = db_transfer.db_instance

    def patch(self, obj, name, value):
        previous = obj.__dict__.get(name, getattr(obj, name))
        self.saved.append((obj, name, previous))
        setattr(obj, name, value)

    def tearDown(self):
        for obj, name, previous in reversed(self.saved):
            setattr(obj, name, previous)
        db_transfer.db_instance = self.old_db_instance
        shutil.rmtree(self.tempdir)

    def patch_pool(self, pool):
        self.patch(db_transfer.ServerPool, 'get_instance',
                   staticmethod(lambda: pool))


class FakeCursor(object):
    def __init__(self, conn):
        self.conn = conn

    def execute(self, query):
        self.conn.queries.append(query)
        if query.startswith('UPDATE') and self.conn.fail_execute:
            raise RuntimeError('simulated UPDATE failure')
        if not query.startswith('UPDATE') and self.conn.fail_metadata:
            raise RuntimeError('simulated optional metadata failure')

    def close(self):
        pass


class FakeConnection(object):
    def __init__(self):
        self.queries = []
        self.fail_execute = False
        self.fail_commit = False
        self.fail_metadata = False
        self.commits = 0
        self.rollbacks = 0
        self.closes = 0

    def cursor(self):
        return FakeCursor(self)

    def autocommit(self, enabled):
        pass

    def commit(self):
        if self.fail_commit:
            raise RuntimeError('simulated commit failure')
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closes += 1


class BillingRegressionTest(ManagementTestCase):
    def setUp(self):
        ManagementTestCase.setUp(self)
        self.conn = FakeConnection()
        self.previous_cymysql = sys.modules.get('cymysql')
        sys.modules['cymysql'] = Namespace(connect=lambda **kw: self.conn)
        self.transfer = db_transfer.Dbv3Transfer.__new__(db_transfer.Dbv3Transfer)
        db_transfer.TransferBase.__init__(self.transfer)
        self.transfer.user_pass = {}
        self.transfer.cfg = {
            'ssl_enable': 0, 'host': 'unused', 'port': 3306,
            'user': 'unused', 'password': 'unused', 'db': 'unused',
            'transfer_mul': 1,
        }
        self.transfer.update_node_state = False
        self.transfer.pull_ok = True
        self.samples = {PORT: [3 * 1024 * 1024, 0]}
        self.patch_pool(Namespace(get_servers_transfer=lambda: copy.deepcopy(self.samples)))

    def tearDown(self):
        if self.previous_cymysql is None:
            del sys.modules['cymysql']
        else:
            sys.modules['cymysql'] = self.previous_cymysql
        ManagementTestCase.tearDown(self)

    def updates(self):
        return [query for query in self.conn.queries if query.startswith('UPDATE')]

    def test_failed_update_is_retried_without_advancing_baseline(self):
        self.conn.fail_execute = True
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.last_update_transfer, {})
        self.conn.fail_execute = False
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 2)
        self.assertEqual(self.transfer.last_update_transfer[PORT], self.samples[PORT])
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 2)

    def test_failed_commit_is_not_acknowledged(self):
        self.conn.fail_commit = True
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.last_update_transfer, {})
        self.conn.fail_commit = False
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 2)
        self.assertEqual(self.conn.commits, 1)

    def force_sample(self):
        self.transfer.force_update_transfer.add(PORT)
        self.transfer.last_get_transfer = {PORT: [3 * 1024 * 1024 + 4096, 0]}
        self.transfer.last_update_transfer = {PORT: [3 * 1024 * 1024, 0]}
        self.samples = {}

    def test_forced_tail_bypasses_batch_threshold(self):
        self.force_sample()
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 1)
        self.assertTrue('u+4096' in self.updates()[0])
        self.assertEqual(self.transfer.force_update_transfer, set())
        self.assertEqual(self.transfer.last_get_transfer, {})
        self.assertEqual(self.transfer.last_update_transfer, {})

    def test_failed_forced_tail_survives_retry_and_new_listener_sample(self):
        self.force_sample()
        # ServerPool exposes lifetime totals: the replacement's 128 bytes are
        # added to the retired source, rather than resetting the user total.
        self.samples = {PORT: [3 * 1024 * 1024 + 4096 + 128, 0]}
        self.conn.fail_execute = True
        self.transfer.push_db_all_user()
        self.assertTrue(PORT in self.transfer.force_update_transfer)
        self.assertEqual(self.transfer.last_get_transfer[PORT], self.samples[PORT])
        self.conn.fail_execute = False
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 2)
        self.assertTrue('u+4224' in self.updates()[1])
        self.samples[PORT][0] += 64
        self.transfer.user_pass[PORT] = 40
        self.transfer.push_db_all_user()
        self.assertTrue('u+64' in self.updates()[2])

    def test_forced_sample_without_previous_success_is_flushed(self):
        self.transfer.force_update_transfer.add(PORT)
        self.transfer.last_get_transfer = {PORT: [4096, 32]}
        self.samples = {}
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 1)
        self.assertTrue('u+4096' in self.updates()[0])
        self.assertTrue('d+32' in self.updates()[0])

    def test_cache_clear_keeps_uncommitted_forced_sample(self):
        self.force_sample()
        self.transfer.clear_cache(PORT)
        self.assertTrue(PORT in self.transfer.force_update_transfer)
        self.assertTrue(PORT in self.transfer.last_get_transfer)

    def test_repeated_queue_and_failed_final_flush_do_not_double_bill(self):
        self.transfer.push_db_all_user()
        self.samples[PORT][0] += 4096
        self.transfer.queue_port_transfer(PORT)
        self.transfer.queue_port_transfer(PORT)
        self.conn.fail_execute = True
        self.assertRaises(RuntimeError, self.transfer.flush_all_user)
        self.assertTrue(PORT in self.transfer.force_update_transfer)
        self.conn.fail_execute = False
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(len(self.updates()), 3)
        self.assertTrue('u+4096' in self.updates()[1])
        self.assertTrue('u+4096' in self.updates()[2])
        self.assertEqual(self.transfer.last_update_transfer[PORT], self.samples[PORT])

    def test_accumulated_retirement_samples_preserve_each_delta_once(self):
        self.transfer.push_db_all_user()
        self.samples[PORT][0] += 10
        self.transfer.queue_port_transfer(PORT)
        self.conn.fail_execute = True
        self.transfer.push_db_all_user()
        self.samples[PORT][0] += 128
        self.transfer.queue_port_transfer(PORT)
        self.transfer.queue_port_transfer(PORT)
        self.samples[PORT][0] += 64
        self.transfer.queue_port_transfer(PORT)
        self.conn.fail_execute = False
        self.transfer.flush_all_user()
        self.assertTrue('u+202' in self.updates()[-1])
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 3)
        self.assertEqual(self.transfer.last_update_transfer[PORT], self.samples[PORT])

    def test_optional_metadata_failure_does_not_rebill_committed_traffic(self):
        self.conn.fail_metadata = True
        self.transfer.update_node_state = True
        self.transfer.cfg['node_id'] = 1
        self.transfer.ss_node_info_name = 'ss_node_info'
        self.transfer.start_time = 0
        self.transfer.load = lambda: '0 0 0'
        self.transfer.port_uid_table[PORT] = 1
        self.transfer.push_db_all_user()
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 1)
        self.assertEqual(self.conn.commits, 1)
        self.assertEqual(self.transfer.last_update_transfer[PORT], self.samples[PORT])

    def test_v3_shared_retirement_forces_small_user_tail(self):
        shared, user = 19000, 19001
        pool = empty_pool()
        old = CounterRelay(shared, users={user: [3 * 1024 * 1024, 0]}, shared=True)
        pool.tcp_servers_pool[shared] = old
        self.patch_pool(pool)
        self.transfer.mu_ports = {shared: b'test'}
        self.transfer.push_db_all_user()
        old.users[user][0] += 4096
        self.transfer.queue_port_transfer(shared)
        pool.cb_del_server(shared, next_tick=True)
        old.finish_close()
        pool.tcp_servers_pool[shared] = CounterRelay(shared, users={user: [20, 0]}, shared=True)
        self.transfer.push_db_all_user()
        self.assertEqual(len(self.updates()), 2)
        self.assertTrue('u+4116' in self.updates()[-1])
        self.assertEqual(self.transfer.last_update_transfer[user], [3 * 1024 * 1024 + 4116, 0])


def _manage_json_process(path, action, user, started, finished):
    manage = mujson_mgr.MuMgr.__new__(mujson_mgr.MuMgr)
    manage.config_path = path
    manage.server_addr = '127.0.0.1'
    manage.data = mujson_mgr.MuJsonLoader()
    manage.userinfo = lambda row: 'test user'
    manage.data.load(path)  # Deliberately stale by the time the lock is acquired.
    started.set()
    with open(os.devnull, 'w') as output:
        previous = sys.stdout
        try:
            sys.stdout = output
            getattr(manage, action)(user)
        finally:
            sys.stdout = previous
    finished.set()


class JsonRegressionTest(ManagementTestCase):
    def setUp(self):
        ManagementTestCase.setUp(self)
        self.path = os.path.join(self.tempdir, 'mudb.json')
        self.original = [{'user': 'old', 'port': PORT, 'u': 0, 'd': 0}]
        with open(self.path, 'w') as stream:
            json.dump(self.original, stream)
        self.patch(db_transfer, 'get_config', lambda: Namespace(MUDB_FILE=self.path))

    def read_rows(self):
        with open(self.path, 'r') as stream:
            return json.load(stream)

    def test_legacy_stale_snapshot_cannot_overwrite_accounting(self):
        loader = mujson_mgr.MuJsonLoader()
        loader.load(self.path)
        loader.json.append({'user': 'new', 'port': PORT + 1, 'u': 0, 'd': 0})
        db_transfer.MuJsonTransfer().update_all_user({PORT: [128, 64]})
        failed = False
        try:
            loader.save(self.path)
        except RuntimeError:
            failed = True
        self.assertTrue(failed, 'a stale whole-file save must report a conflict')
        self.assertEqual(self.read_rows()[0]['u'], 128)

    def test_read_permission_failure_does_not_become_empty_database(self):
        loader = mujson_mgr.MuJsonLoader()
        self.assertRaises(IOError, loader.load, self.tempdir)

    def test_accounting_acknowledges_only_users_present_in_file(self):
        result = db_transfer.MuJsonTransfer().update_all_user({PORT: [1, 2], PORT + 1: [3, 4]})
        self.assertEqual(result, {PORT: [1, 2]})
        self.assertEqual(self.read_rows()[0]['u'], 1)

    def test_manager_mutations_wait_for_whole_cross_process_transaction(self):
        actions = [('add', {'user': 'added', 'port': PORT + 3}),
                   ('edit', {'port': PORT, 'enable': 0}),
                   ('delete', {'port': PORT + 1}),
                   ('clear_ud', {'port': PORT})]
        for action, user in actions:
            initial = self.original + [{'user': 'remove', 'port': PORT + 1, 'u': 0, 'd': 0}]
            with open(self.path, 'w') as stream:
                json.dump(initial, stream)
            started, finished = multiprocessing.Event(), multiprocessing.Event()
            child = multiprocessing.Process(target=_manage_json_process,
                                            args=(self.path, action, user, started, finished))
            try:
                with json_store.transaction(self.path) as rows:
                    child.start()
                    started.wait(5)
                    self.assertTrue(started.is_set(), 'child did not reach the management operation')
                    finished.wait(0.15)
                    self.assertFalse(finished.is_set(), 'writer did not wait for the transaction lock')
                    rows[0]['u'] = 64
                    rows.append({'user': 'concurrent', 'port': PORT + 2, 'u': 0, 'd': 0})
                child.join(5)
                self.assertEqual(child.exitcode, 0)
                rows = self.read_rows()
                ports = [row['port'] for row in rows]
                self.assertTrue(PORT + 2 in ports, 'concurrent addition was overwritten')
                self.assertEqual(rows[0]['u'], 0 if action == 'clear_ud' else 64)
                if action == 'add':
                    self.assertTrue(PORT + 3 in ports)
                if action == 'edit':
                    self.assertEqual(rows[0]['enable'], 0)
                if action == 'delete':
                    self.assertFalse(PORT + 1 in ports)
            finally:
                if child.is_alive():
                    child.terminate()
                child.join(5)

    def test_failed_atomic_replace_preserves_original_bytes(self):
        with open(self.path, 'rb') as stream:
            before = stream.read()

        def fail_replace(source, destination):
            raise IOError(errno.ENOSPC, 'simulated replacement failure')

        self.patch(json_store, '_atomic_replace', fail_replace)
        self.assertRaises(IOError, db_transfer.MuJsonTransfer().update_all_user, {PORT: [128, 0]})
        with open(self.path, 'rb') as stream:
            self.assertEqual(stream.read(), before)
        self.assertEqual(sorted(os.listdir(self.tempdir)), ['mudb.json', 'mudb.json.lock'])

    @unittest.skipUnless(os.name == 'nt', 'Windows-only replacement retry')
    def test_windows_access_denied_replace_is_retried(self):
        original = json_store.os.replace
        calls = [0]

        def flaky_replace(source, destination):
            calls[0] += 1
            if calls[0] < 3:
                raise OSError(errno.EACCES, 'simulated Windows sharing violation')
            return original(source, destination)

        self.patch(json_store.os, 'replace', flaky_replace)
        with json_store.transaction(self.path) as rows:
            rows[0]['u'] = 128
        self.assertEqual(calls[0], 3)
        self.assertEqual(json_store.read_json(self.path)[0]['u'], 128)

    def test_serialization_failure_preserves_file(self):
        loader = mujson_mgr.MuJsonLoader()
        loader.load(self.path)
        loader.json.append(object())
        self.assertRaises(TypeError, loader.save, self.path)
        self.assertEqual(self.read_rows(), self.original)

    def test_atomic_write_preserves_existing_permissions(self):
        if os.name == 'nt':
            return
        os.chmod(self.path, 0o640)
        db_transfer.MuJsonTransfer().update_all_user({PORT: [1, 2]})
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o640)

    def test_final_user_deletion_commits_empty_array(self):
        manage = mujson_mgr.MuMgr.__new__(mujson_mgr.MuMgr)
        manage.config_path = self.path
        manage.data = mujson_mgr.MuJsonLoader()
        manage.delete({'port': PORT})
        self.assertEqual(self.read_rows(), [])


class FakeRelay(object):
    def __init__(self, config=None, fail_add=False, dual_stack=False):
        self._config = config or {}
        self.closed = False
        self.fail_add = fail_add
        self._server_socket = Namespace(getsockopt=lambda *args: 0 if dual_stack else 1)

    def add_to_loop(self, loop):
        if self.fail_add:
            raise RuntimeError('simulated loop registration failure')

    def close(self, next_tick=False):
        self.closed = True

    def get_ud(self):
        return 0, 0

    def get_users_ud(self):
        return {}, {}


def empty_pool(config=None):
    pool = server_pool.ServerPool.__new__(server_pool.ServerPool)
    pool.config = config or {'server': '127.0.0.1', 'method': 'unused'}
    pool.tcp_servers_pool = {}
    pool.udp_servers_pool = {}
    pool.tcp_ipv6_servers_pool = {}
    pool.udp_ipv6_servers_pool = {}
    pool.dns_resolver = None
    pool.loop = None
    pool.stat_counter = {}
    return pool


class PoolRegressionTest(ManagementTestCase):
    def test_database_speed_limit_zero_overrides_nonzero_global_defaults(self):
        pool = empty_pool({'server': '127.0.0.1', 'method': 'unused',
                           'speed_limit_per_user': 64, 'speed_limit_per_con': 32})
        self.patch_pool(pool)
        self.patch(server_pool.tcprelay, 'TCPRelay', lambda config, *a, **kw: FakeRelay(config))
        self.patch(server_pool.udprelay, 'UDPRelay', lambda config, *a, **kw: FakeRelay(config))
        self.patch(db_transfer.shell, 'get_config', lambda local: {
            'additional_ports_only': False, 'additional_ports': {}})
        self.patch(db_transfer.importloader, 'load', lambda name: Namespace(isTurnOn=lambda row: True))
        rows = [{'port': PORT, 'passwd': 'test', 'enable': 1, 'u': 0, 'd': 0,
                 'transfer_enable': 1000, 'speed_limit_per_user': 0, 'speed_limit_per_con': 0},
                {'port': PORT + 1, 'passwd': 'test', 'enable': 1, 'u': 0, 'd': 0,
                 'transfer_enable': 1000}]
        db_transfer.TransferBase().del_server_out_of_bound_safe([], rows)
        self.assertEqual(pool.tcp_servers_pool[PORT]._config['speed_limit_per_user'], 0)
        self.assertEqual(pool.tcp_servers_pool[PORT]._config['speed_limit_per_con'], 0)
        self.assertEqual(pool.tcp_servers_pool[PORT + 1]._config['speed_limit_per_user'], 64)
        self.assertEqual(pool.tcp_servers_pool[PORT + 1]._config['speed_limit_per_con'], 32)

    def test_udp_failure_rolls_back_tcp_and_allows_retry(self):
        pool = empty_pool()
        tcp = FakeRelay()
        self.patch(server_pool.tcprelay, 'TCPRelay', lambda *a, **kw: tcp)

        def fail_udp(*args, **kw):
            raise OSError(errno.EADDRINUSE, 'simulated UDP conflict')

        self.patch(server_pool.udprelay, 'UDPRelay', fail_udp)
        self.assertEqual(pool.new_server(PORT, {}), False)
        self.assertTrue(tcp.closed)
        self.assertEqual(pool.tcp_servers_pool, {})
        self.assertEqual(pool.udp_servers_pool, {})
        self.assertEqual(pool.server_run_status(PORT), False)
        udp = FakeRelay()
        server_pool.udprelay.UDPRelay = lambda *a, **kw: udp
        self.assertEqual(pool.new_server(PORT, {}), True)
        self.assertEqual(pool.server_run_status(PORT), True)

    def test_loop_registration_failure_closes_both_relays(self):
        pool = empty_pool()
        tcp, udp = FakeRelay(), FakeRelay(fail_add=True)
        self.patch(server_pool.tcprelay, 'TCPRelay', lambda *a, **kw: tcp)
        self.patch(server_pool.udprelay, 'UDPRelay', lambda *a, **kw: udp)
        self.assertEqual(pool.new_server(PORT, {}), False)
        self.assertTrue(tcp.closed and udp.closed)
        self.assertEqual(pool.tcp_servers_pool, {})

    def test_status_requires_udp(self):
        pool = empty_pool()
        pool.tcp_servers_pool[PORT] = FakeRelay()
        self.assertEqual(pool.server_run_status(PORT), False)

    def test_verified_dual_stack_wildcard_counts_as_both_families(self):
        pool = empty_pool({'server': '0.0.0.0', 'server_ipv6': b'[::]', 'method': 'unused'})
        created = []

        def relay(config, *args, **kw):
            created.append(config['server'])
            return FakeRelay(config, dual_stack=True)

        self.patch(server_pool.tcprelay, 'TCPRelay', relay)
        self.patch(server_pool.udprelay, 'UDPRelay', relay)
        self.assertEqual(pool.new_server(PORT, {}), True)
        self.assertEqual(len(created), 2)
        self.assertEqual(pool.server_run_status(PORT), True)

    def test_unsupported_ipv6_wildcard_has_explicit_ipv4_fallback(self):
        pool = empty_pool({'server': '127.0.0.1', 'server_ipv6': '::', 'method': 'unused'})

        def relay(config, *args, **kw):
            if config['server'] == '::':
                raise OSError(errno.EAFNOSUPPORT, 'IPv6 unavailable')
            return FakeRelay(config)

        self.patch(server_pool.tcprelay, 'TCPRelay', relay)
        self.patch(server_pool.udprelay, 'UDPRelay', relay)
        self.assertEqual(pool.new_server(PORT, {}), True)
        self.assertEqual(pool.server_run_status(PORT), True)
        self.assertTrue(PORT in pool._ipv6_fallback_ports)
        pool.cb_del_server(PORT, next_tick=False)
        self.assertEqual(pool.server_run_status(PORT), False)

    def test_ipv4_failure_rolls_back_already_created_ipv6_pair(self):
        pool = empty_pool({'server': '127.0.0.1', 'server_ipv6': '::1', 'method': 'unused'})
        created = []

        def relay(config, *args, **kw):
            if config['server'] == '127.0.0.1':
                raise OSError(errno.EADDRINUSE, 'IPv4 address in use')
            item = FakeRelay(config)
            created.append(item)
            return item

        self.patch(server_pool.tcprelay, 'TCPRelay', relay)
        self.patch(server_pool.udprelay, 'UDPRelay', relay)
        self.assertEqual(pool.new_server(PORT, {}), False)
        self.assertTrue(all(item.closed for item in created))
        self.assertEqual(pool.tcp_ipv6_servers_pool, {})
        self.assertEqual(pool.udp_ipv6_servers_pool, {})

    def test_real_udp_port_conflict_releases_tcp_socket_and_can_retry(self):
        occupied = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        occupied.bind(('127.0.0.1', 0))
        port = occupied.getsockname()[1]
        config = {'server': '127.0.0.1', 'method': 'none', 'password': b'test',
                  'protocol': 'origin', 'obfs': 'plain', 'protocol_param': b'',
                  'timeout': 60, 'fast_open': False, 'udp_cache': 64, 'udp_timeout': 60}
        pool = empty_pool(config)
        pool.loop = eventloop.EventLoop()
        try:
            self.assertEqual(pool.new_server(port, {}), False)
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                probe.bind(('127.0.0.1', port))
            finally:
                probe.close()
            occupied.close()
            self.assertEqual(pool.new_server(port, {}), True)
            self.assertEqual(pool.server_run_status(port), True)
        finally:
            occupied.close()
            pool.cb_del_server(port, next_tick=False)


class CounterRelay(object):
    """A relay whose counters remain writable until deferred close completes."""
    def __init__(self, port, upload=0, users=None, shared=False):
        self._config = {'server_port': port, 'password': b'test',
                        'protocol': 'auth_aes128_md5' if shared else 'origin',
                        'protocol_param': b'#' if shared else b''}
        self.mu = shared
        self.upload = upload
        self.download = 0
        self.users = users or {}
        self._closed = False
        self._server_socket = object()
        self._fd_to_handlers = {1: object()}
        self._sockets = set()

    def get_ud(self):
        return self.upload, self.download

    def get_users_ud(self):
        upload, download = {}, {}
        for uid, values in self.users.items():
            upload[struct.pack('<I', uid)] = values[0]
            download[struct.pack('<I', uid)] = values[1]
        return upload, download

    def update_users(self, users):
        pass

    def close(self, next_tick=False):
        self._closed = True
        if not next_tick:
            self.finish_close()

    def finish_close(self):
        self._server_socket = None
        self._fd_to_handlers.clear()


class CollectingTransfer(db_transfer.TransferBase):
    def __init__(self):
        db_transfer.TransferBase.__init__(self)
        self.pull_ok = True
        self.billed = {}
        self.fail_write = False

    def update_all_user(self, changes):
        if self.fail_write:
            return {}
        for uid, delta in changes.items():
            previous = self.billed.setdefault(uid, [0, 0])
            previous[0] += delta[0]
            previous[1] += delta[1]
        return changes


class SourceAccountingRegressionTest(ManagementTestCase):
    SHARED = 19000
    USER = 19001
    OTHER_SHARED = 19002

    def setUp(self):
        ManagementTestCase.setUp(self)
        self.pool = empty_pool()
        self.patch_pool(self.pool)
        self.transfer = CollectingTransfer()
        self.transfer.mu_ports = {self.SHARED: b'test', self.OTHER_SHARED: b'test'}

    def add_relay(self, port, upload=0, users=None, shared=False, pool_name='tcp_servers_pool'):
        relay = CounterRelay(port, upload, users, shared)
        getattr(self.pool, pool_name)[port] = relay
        return relay

    def test_shared_restart_preserves_unbilled_user_tail(self):
        old = self.add_relay(self.SHARED, users={self.USER: [100, 0]}, shared=True)
        self.transfer.push_db_all_user()
        old.users[self.USER][0] = 130
        self.transfer.queue_port_transfer(self.SHARED)
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        old.finish_close()
        self.add_relay(self.SHARED, users={self.USER: [20, 0]}, shared=True)
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [150, 0])
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [150, 0])
        self.assertFalse(self.SHARED in self.transfer.billed)

    def test_multiple_shared_and_direct_sources_remain_additive(self):
        first = self.add_relay(self.SHARED, users={self.USER: [100, 10]}, shared=True)
        second = self.add_relay(self.OTHER_SHARED, users={self.USER: [200, 20]}, shared=True,
                                pool_name='udp_ipv6_servers_pool')
        direct = self.add_relay(self.USER, upload=50)
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [350, 30])
        first.users[self.USER] = [130, 13]
        second.users[self.USER] = [230, 23]
        direct.upload = 70
        self.transfer.queue_port_transfer(self.SHARED)
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        first.users[self.USER] = [137, 14]
        first.finish_close()
        self.add_relay(self.SHARED, users={self.USER: [20, 2]}, shared=True)
        self.transfer.queue_port_transfer(self.USER)
        self.pool.cb_del_server(self.USER, next_tick=True)
        direct.finish_close()
        self.add_relay(self.USER, upload=11)
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [468, 39])
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [468, 39])

    def test_deferred_close_tail_is_sampled_until_handlers_are_closed(self):
        old = self.add_relay(self.USER, upload=100)
        self.transfer.push_db_all_user()
        old.upload = 130
        self.transfer.queue_port_transfer(self.USER)
        self.pool.cb_del_server(self.USER, next_tick=True)
        old.upload = 141
        self.add_relay(self.USER, upload=20)
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [161, 0])
        old.upload = 147
        old.finish_close()
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [167, 0])
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [167, 0])
        self.assertEqual(getattr(self.pool, '_retiring_relays', []), [])

    def test_reused_direct_user_excludes_old_tail_before_and_after_new_bind(self):
        old = self.add_relay(self.USER, upload=100)
        self.transfer.push_db_all_user()
        old.upload = 130
        self.pool.cb_del_server(self.USER, next_tick=True)
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        old.upload = 141
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [100, 0])
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [130, 0])

        # A failed bind can leave restoration several samples ahead of reuse.
        self.transfer.restore_user(self.USER)
        self.add_relay(self.USER, upload=20)
        old.upload = 147
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [120, 0])
        old.finish_close()
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [120, 0])
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [150, 0])
        self.assertEqual(self.pool._retiring_relays, [])

    def test_reused_shared_user_excludes_only_old_user_source_contribution(self):
        other_user = self.USER + 10
        old = self.add_relay(self.SHARED, shared=True, users={
            self.USER: [100, 10], other_user: [80, 8]})
        self.transfer.push_db_all_user()
        old.users[self.USER] = [130, 13]
        old.users[other_user] = [90, 9]
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        self.add_relay(self.SHARED, shared=True, users={self.USER: [20, 2]})
        self.add_relay(self.OTHER_SHARED, shared=True, users={self.USER: [7, 1]},
                       pool_name='udp_ipv6_servers_pool')
        direct = self.add_relay(self.USER, upload=3)
        direct.download = 1
        old.users[self.USER] = [147, 16]
        old.users[other_user] = [98, 10]
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [130, 14])
        self.assertEqual(self.transfer.billed[other_user], [98, 10])
        old.finish_close()
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [130, 14])
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [160, 17])

    def test_reused_user_excludes_first_late_appearance_on_old_shared_source(self):
        other_user = self.USER + 10
        old = self.add_relay(self.SHARED, shared=True, users={other_user: [5, 1]})
        self.transfer.push_db_all_user()
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        old.users[self.USER] = [17, 3]
        old.users[other_user] = [8, 2]
        self.add_relay(self.SHARED, shared=True, users={self.USER: [20, 2]})
        old.finish_close()
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [20, 2])
        self.assertEqual(self.transfer.billed[other_user], [8, 2])
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [20, 2])

    def test_reuse_excludes_shared_source_retired_after_user_deletion(self):
        old = self.add_relay(self.SHARED, shared=True, users={self.USER: [100, 0]})
        self.transfer.push_db_all_user()
        old.users[self.USER][0] = 130
        # Deleted user and shared-listener rows may be visited in this order.
        self.transfer.forget_user(self.USER)
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        self.transfer.restore_user(self.USER)
        old.users[self.USER][0] = 147
        self.add_relay(self.SHARED, shared=True, users={self.USER: [20, 0]})
        old.finish_close()
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [120, 0])
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [150, 0])

    def test_repeated_reuse_excludes_overlapping_direct_and_shared_generations(self):
        first_shared = self.add_relay(self.SHARED, shared=True,
                                      users={self.USER: [100, 10]})
        first_direct = self.add_relay(self.USER, upload=50)
        first_direct.download = 5
        self.transfer.push_db_all_user()
        first_shared.users[self.USER] = [130, 13]
        first_direct.upload, first_direct.download = 70, 7
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        self.pool.cb_del_server(self.USER, next_tick=True)
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        second_shared = self.add_relay(self.SHARED, shared=True,
                                       users={self.USER: [20, 2]})
        second_direct = self.add_relay(self.USER, upload=10)
        second_direct.download = 1
        first_shared.users[self.USER] = [147, 14]
        first_direct.upload, first_direct.download = 83, 8
        first_direct.finish_close()
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [180, 18])
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [230, 23])

        second_shared.users[self.USER] = [25, 3]
        second_direct.upload, second_direct.download = 14, 2
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        self.pool.cb_del_server(self.USER, next_tick=True)
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [239, 25])
        self.add_relay(self.SHARED, shared=True, users={self.USER: [7, 1]})
        third_direct = self.add_relay(self.USER, upload=4)
        third_direct.download = 1
        first_shared.users[self.USER] = [160, 16]
        second_shared.users[self.USER] = [33, 4]
        second_direct.upload, second_direct.download = 20, 3
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [191, 20])
        for relay in (second_shared, first_shared, second_direct):
            relay.finish_close()
            self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [191, 20])
        self.assertEqual(self.pool.get_servers_transfer()[self.USER], [250, 27])
        self.assertEqual(self.pool._retiring_relays, [])
        self.assertEqual(self.transfer.force_update_transfer, set())

    def test_reused_user_retry_commits_only_new_source_bytes(self):
        old = self.add_relay(self.SHARED, shared=True, users={self.USER: [100, 0]})
        self.transfer.push_db_all_user()
        old.users[self.USER][0] = 130
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        current = self.add_relay(self.USER, upload=20)
        old.users[self.USER][0] = 147
        self.transfer.fail_write = True
        self.assertRaises(RuntimeError, self.transfer.flush_all_user)
        self.assertEqual(self.transfer.billed[self.USER], [100, 0])
        self.assertEqual(self.transfer.last_get_transfer[self.USER], [150, 0])
        old.users[self.USER][0] = 155
        old.finish_close()
        current.upload = 25
        self.transfer.fail_write = False
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [125, 0])
        self.assertEqual(self.transfer.force_update_transfer, set())

    def test_bulk_direct_deletion_uses_linear_freeze_state_and_source_reads(self):
        sampled = []
        original_sample = self.pool._relay_transfer

        def record_sample(port, relay):
            sampled.append(port)
            return original_sample(port, relay)

        self.patch(self.pool, '_relay_transfer', record_sample)
        relays = []
        for offset in range(32):
            user = self.USER + offset
            relays.append(self.add_relay(user, upload=offset + 1))
            self.pool.cb_del_server(user, next_tick=True)
            self.transfer.forget_user(user)
            count = offset + 1
            if count in (8, 16, 32):
                limits = self.pool._retiring_user_limits
                self.assertEqual(sum(len(values) for values in limits.values()), count)
                self.assertEqual(len(sampled), count * 2)
                for source, values in limits.items():
                    self.assertEqual(list(values), [source._config['server_port']])
        for relay in relays:
            relay.finish_close()
        self.transfer.flush_all_user()
        self.assertEqual(self.pool._retiring_relays, [])
        self.assertEqual(self.pool._retiring_user_limits, {})

        self.assertEqual(self.pool._retiring_user_sources, {})
        self.assertEqual(self.pool._retiring_source_users, {})
        self.assertEqual(self.pool._retiring_shared_sources, set())
        self.assertEqual(self.transfer.force_update_transfer, set())

    def test_direct_extra_user_source_remains_indexed_through_same_port_reuse(self):
        old = self.add_relay(self.SHARED, upload=10)
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        # Preserve real user-counter attribution even on a non-shared source.
        old.users[self.USER] = [100, 0]
        self.transfer.push_db_all_user()
        old.users[self.USER][0] = 130
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        current = self.add_relay(self.SHARED, upload=5, users={self.USER: [20, 0]})
        old.users[self.USER][0] = 147
        self.transfer.push_db_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [120, 0])

        self.pool.cb_del_server(self.SHARED, next_tick=True)
        old.finish_close()
        self.pool.get_servers_transfer()
        # Folding the first relay must retain the second relay's candidate.
        self.transfer.forget_user(self.USER)
        self.transfer.restore_user(self.USER)
        self.add_relay(self.SHARED, upload=1, users={self.USER: [7, 0]})
        current.users[self.USER][0] = 39
        current.finish_close()
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [127, 0])
        self.assertEqual(self.transfer.billed[self.SHARED], [16, 0])
        self.assertEqual(self.pool._retiring_relays, [])

    def test_failed_write_and_shared_retirement_retry_exact_remaining_totals(self):
        old = self.add_relay(self.SHARED, users={self.USER: [100, 0]}, shared=True)
        self.transfer.push_db_all_user()
        self.transfer.fail_write = True
        old.users[self.USER][0] = 130
        self.transfer.queue_port_transfer(self.SHARED)
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        old.users[self.USER][0] = 140
        old.finish_close()
        self.add_relay(self.SHARED, users={self.USER: [20, 0]}, shared=True)
        self.assertRaises(RuntimeError, self.transfer.flush_all_user)
        self.assertEqual(self.transfer.billed[self.USER], [100, 0])
        self.transfer.fail_write = False
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [160, 0])

    def test_final_close_keeps_user_totals_available_for_flush(self):
        old = self.add_relay(self.SHARED, users={self.USER: [100, 10]}, shared=True)
        self.transfer.push_db_all_user()
        old.users[self.USER] = [130, 13]
        self.transfer.del_servers()
        self.assertEqual(self.pool.tcp_servers_pool, {})
        self.transfer.flush_all_user()
        self.transfer.flush_all_user()
        self.assertEqual(self.transfer.billed[self.USER], [130, 13])
        self.assertEqual(self.pool._retiring_relays, [])

    def test_retired_counter_does_not_prevent_confirmed_json_user_deletion(self):
        path = os.path.join(self.tempdir, 'users.json')
        shared_row = {'port': self.SHARED, 'user': 'shared', 'passwd': 'test',
                      'u': 0, 'd': 0, 'transfer_enable': 1000, 'enable': 1,
                      'protocol': 'auth_aes128_md5', 'protocol_param': '#'}
        user_row = {'port': self.USER, 'user': 'user', 'passwd': 'test',
                    'u': 0, 'd': 0, 'transfer_enable': 1000, 'enable': 1}
        with open(path, 'w') as stream:
            json.dump([shared_row, user_row], stream)
        self.patch(db_transfer, 'get_config', lambda: Namespace(MUDB_FILE=path))
        self.patch(db_transfer.shell, 'get_config', lambda local: {
            'additional_ports_only': True, 'additional_ports': {}})
        self.patch(db_transfer.importloader, 'load', lambda name: Namespace(isTurnOn=lambda row: True))
        transfer = db_transfer.MuJsonTransfer()
        transfer.pull_ok = True
        transfer.mu_ports = {self.SHARED: b'test'}
        old = self.add_relay(self.SHARED, users={self.USER: [100, 0]}, shared=True)
        transfer.push_db_all_user()
        old.users[self.USER][0] = 130
        transfer.queue_port_transfer(self.SHARED)
        self.pool.cb_del_server(self.SHARED, next_tick=True)
        old.finish_close()
        with json_store.transaction(path) as rows:
            rows[:] = []
        transfer.del_server_out_of_bound_safe([shared_row, user_row], [])
        transfer.flush_all_user()
        self.assertEqual(transfer.force_update_transfer, set())
        self.assertEqual(json_store.read_json(path), [])


class ManagerRegressionTest(ManagementTestCase):
    def make_manager(self, data):
        mgr = manager.Manager.__new__(manager.Manager)
        mgr._config = {'server': '127.0.0.1', 'server_port': PORT}
        mgr._relays = {}
        mgr._dns_resolver = None
        mgr._loop = None
        mgr.responses = []
        mgr._control_socket = Namespace(recvfrom=lambda size: (data, ('127.0.0.1', 1)))
        mgr._send_control_data = mgr.responses.append
        return mgr

    def test_invalid_commands_do_not_escape_and_valid_ping_still_works(self):
        commands = [b'add: {"server_port":"invalid"}', b'add: []',
                    b'add: 3', b'add: {"server_port":0}',
                    b'add: {"server_port":65536}', b'add: {"server_port":true}',
                    b'add: {"server_port":1.5}', b'remove: {}',
                    b'ping: []', b'unknown', b'\xff']
        for data in commands:
            mgr = self.make_manager(data)
            calls = []
            mgr.add_port = lambda config: calls.append('add')
            mgr.remove_port = lambda config: calls.append('remove')
            mgr.handle_event(mgr._control_socket, 1, eventloop.POLL_IN)
            self.assertEqual(calls, [], 'invalid command reached listener management')
            self.assertEqual(mgr.responses, [b'error'])
            mgr._control_socket.recvfrom = lambda size: (b'ping', ('127.0.0.1', 1))
            mgr.handle_event(mgr._control_socket, 1, eventloop.POLL_IN)
            self.assertEqual(mgr.responses[-1], b'pong')

    def test_add_failure_closes_tcp_and_reports_error(self):
        mgr = self.make_manager(b'add: {"server_port":18388}')
        tcp = FakeRelay()
        self.patch(manager.tcprelay, 'TCPRelay', lambda *a, **kw: tcp)

        def fail_udp(*args, **kw):
            raise OSError(errno.EADDRINUSE, 'simulated UDP conflict')

        self.patch(manager.udprelay, 'UDPRelay', fail_udp)
        mgr.handle_event(mgr._control_socket, 1, eventloop.POLL_IN)
        self.assertTrue(tcp.closed)
        self.assertEqual(mgr._relays, {})
        self.assertEqual(mgr.responses, [b'error'])

    def test_valid_add_remove_and_ping_control(self):
        mgr = self.make_manager(b'add: {"server_port":"18388"}')
        tcp, udp = FakeRelay(), FakeRelay()
        self.patch(manager.tcprelay, 'TCPRelay', lambda *a, **kw: tcp)
        self.patch(manager.udprelay, 'UDPRelay', lambda *a, **kw: udp)
        mgr.handle_event(mgr._control_socket, 1, eventloop.POLL_IN)
        self.assertTrue(PORT in mgr._relays)
        self.assertEqual(mgr.responses, [b'ok'])
        mgr._control_socket.recvfrom = lambda size: (b'remove: {"server_port":18388}', ('127.0.0.1', 1))
        mgr.handle_event(mgr._control_socket, 1, eventloop.POLL_IN)
        self.assertEqual(mgr._relays, {})
        self.assertTrue(tcp.closed and udp.closed)
        self.assertEqual(mgr.responses, [b'ok', b'ok'])
        del mgr._config['server_port']
        mgr._control_socket.recvfrom = lambda size: (b'ping', ('127.0.0.1', 1))
        mgr.handle_event(mgr._control_socket, 1, eventloop.POLL_IN)
        self.assertEqual(mgr.responses[-1], b'pong')


class WorkerRegressionTest(ManagementTestCase):
    def fake_pool(self):
        return Namespace(
            thread=Namespace(is_alive=lambda: True, error=None),
            stopped=False, get_servers_transfer=lambda: {},
            tcp_servers_pool={}, tcp_ipv6_servers_pool={})

    def setup_worker(self, transfer, pool):
        self.patch_pool(pool)
        pool.stop = lambda: setattr(pool, 'stopped', True)
        self.patch(db_transfer, 'load_config', lambda: None)
        self.patch(db_transfer, 'get_config', lambda: configloader.g_config)
        self.patch(configloader, 'g_config', Namespace(UPDATE_TIME=0))
        self.patch(db_transfer.shell, 'log_shadowsocks_version', lambda: None)
        import socket
        self.patch(socket, 'setdefaulttimeout', lambda value: None)

    def test_reload_error_keeps_previous_configuration_and_cleans_up(self):
        pool = self.fake_pool()

        class Transfer(db_transfer.TransferBase):
            def __init__(self):
                db_transfer.TransferBase.__init__(self)
                self.cfg = {'value': 'good'}
                self.loads = 0
                self.polls = []
                self.cleaned = False
                self.event = Namespace(wait=lambda delay: len(self.polls) >= 2)

            def load_cfg(self):
                self.loads += 1
                self.cfg['value'] = 'broken' if self.loads == 1 else 'new'
                if self.loads == 1:
                    raise ValueError('simulated reload failure')

            def push_db_all_user(self):
                self.polls.append(self.cfg['value'])

            def pull_db_all_user(self):
                return []

            def del_server_out_of_bound_safe(self, before, after):
                pass

            def del_servers(self):
                self.cleaned = True

        transfer = Transfer()
        self.setup_worker(transfer, pool)
        db_transfer.TransferBase.thread_db(lambda: transfer)
        self.assertEqual(transfer.polls[:2], ['good', 'new'])
        self.assertTrue(transfer.cleaned)
        self.assertTrue(pool.stopped)
        self.assertTrue(db_transfer.db_instance is None)

    def test_fatal_worker_failure_causes_nonzero_cli_status(self):
        code = """
import sys
sys.path.insert(0, sys.argv[1])
import server
class Config(object):
    API_INTERFACE = 'mudbjson'
class Transfer(object):
    @staticmethod
    def thread_db(factory):
        raise RuntimeError('simulated fatal worker failure')
server.get_config = lambda: Config()
server.db_transfer.MuJsonTransfer = Transfer
server.main()
"""
        child = subprocess.Popen([sys.executable, '-c', code, ROOT],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        output, errors = child.communicate()
        self.assertTrue(child.returncode != 0, 'worker failure returned process status zero')

    def test_failed_api_module_reload_restores_detached_snapshot(self):
        pool = self.fake_pool()
        observed = []

        class Transfer(db_transfer.TransferBase):
            def __init__(self):
                db_transfer.TransferBase.__init__(self)
                self.event = Namespace(wait=lambda delay: True)

            def push_db_all_user(self):
                observed.append(db_transfer.get_config().MYSQL_CONFIG)

            def pull_db_all_user(self):
                return []

            def del_server_out_of_bound_safe(self, before, after):
                pass

        transfer = Transfer()
        self.setup_worker(transfer, pool)
        configloader.g_config.MYSQL_CONFIG = 'last-good.json'

        def broken_reload():
            configloader.g_config.MYSQL_CONFIG = 'partially-reloaded.json'
            raise ValueError('simulated partial module reload')

        self.patch(db_transfer, 'load_config', broken_reload)
        db_transfer.TransferBase.thread_db(lambda: transfer)
        self.assertEqual(observed, ['last-good.json', 'last-good.json'])
        self.assertEqual(db_transfer.get_config().MYSQL_CONFIG, 'last-good.json')

    def test_failed_final_flush_still_cleans_up_and_keeps_pending_values(self):
        pool = self.fake_pool()
        pool.get_servers_transfer = lambda: {PORT: [4096, 0]}

        class Transfer(db_transfer.TransferBase):
            def __init__(self):
                db_transfer.TransferBase.__init__(self)
                self.pull_ok = True
                self.cleaned = False
                self.event = Namespace(wait=lambda delay: True)

            def update_all_user(self, delta):
                return {}

            def pull_db_all_user(self):
                return []

            def del_server_out_of_bound_safe(self, before, after):
                pass

            def del_servers(self):
                self.cleaned = True

        transfer = Transfer()
        self.setup_worker(transfer, pool)
        self.assertRaises(RuntimeError, db_transfer.TransferBase.thread_db, lambda: transfer)
        self.assertTrue(pool.stopped and transfer.cleaned)
        self.assertTrue(db_transfer.db_instance is transfer)
        self.assertEqual(transfer.last_get_transfer[PORT], [4096, 0])
        self.assertTrue(PORT in transfer.force_update_transfer)

    def test_relay_worker_death_is_fatal_and_always_cleans_up(self):
        pool = self.fake_pool()
        pool.thread.is_alive = lambda: False

        class Transfer(db_transfer.TransferBase):
            def __init__(self):
                db_transfer.TransferBase.__init__(self)
                self.cleaned = False

            def update_all_user(self, delta):
                return delta

            def pull_db_all_user(self):
                return []

            def del_server_out_of_bound_safe(self, before, after):
                pass

            def del_servers(self):
                self.cleaned = True

        transfer = Transfer()
        self.setup_worker(transfer, pool)
        self.assertRaises(RuntimeError, db_transfer.TransferBase.thread_db, lambda: transfer)
        self.assertTrue(pool.stopped and transfer.cleaned)

    def test_signal_shutdown_waits_for_worker_cleanup(self):
        if os.name == 'nt':
            return
        code = """
import os, signal, sys, threading
sys.path.insert(0, sys.argv[1])
import server
ready, stop = threading.Event(), threading.Event()
class Config(object):
    API_INTERFACE = 'mudbjson'
class Transfer(object):
    @staticmethod
    def thread_db(factory):
        ready.set()
        try:
            stop.wait(5)
        finally:
            with open(sys.argv[2], 'w') as output:
                output.write('cleaned')
    @staticmethod
    def thread_db_stop():
        stop.set()
def terminate():
    ready.wait(5)
    os.kill(os.getpid(), getattr(signal, sys.argv[3]))
server.get_config = lambda: Config()
server.db_transfer.MuJsonTransfer = Transfer
sender = threading.Thread(target=terminate)
sender.daemon = True
sender.start()
server.main()
"""
        for signame in ('SIGTERM', 'SIGQUIT'):
            marker = os.path.join(self.tempdir, signame)
            child = subprocess.Popen([sys.executable, '-c', code, ROOT, marker, signame],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            output, errors = child.communicate()
            self.assertEqual(child.returncode, 0, errors)
            with open(marker, 'r') as stream:
                self.assertEqual(stream.read(), 'cleaned')


class SelectCursor(object):
    def __init__(self, conn):
        self.conn = conn
        self.query = None

    def execute(self, query):
        self.query = query
        if self.conn.fail_node and 'FROM ss_node' in query:
            raise RuntimeError('simulated node SELECT failure')
        if self.conn.fail_users and 'FROM user' in query:
            raise RuntimeError('simulated user SELECT failure')

    def fetchone(self):
        return self.conn.node

    def fetchall(self):
        if self.conn.responses:
            response = self.conn.responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return response
        return []

    def close(self):
        self.conn.cursor_closes += 1


class SelectConnection(object):
    def __init__(self):
        self.fail_node = False
        self.fail_users = False
        self.node = (1,)
        self.responses = []
        self.cursor_closes = 0

    def cursor(self):
        return SelectCursor(self)

    def commit(self):
        pass


class FailedReadRegressionTest(ManagementTestCase):
    def make_transfer(self, node_state=False):
        transfer = db_transfer.Dbv3Transfer.__new__(db_transfer.Dbv3Transfer)
        db_transfer.TransferBase.__init__(transfer)
        transfer.update_node_state = node_state
        transfer.cfg = {'node_id': 1, 'transfer_mul': 1}
        return transfer

    def test_node_select_failure_is_not_an_empty_user_snapshot(self):
        conn = SelectConnection()
        conn.fail_node = True
        self.assertRaises(RuntimeError, self.make_transfer(True).pull_db_users, conn)
        self.assertEqual(conn.cursor_closes, 1)

    def test_user_select_failure_is_not_an_empty_user_snapshot(self):
        conn = SelectConnection()
        conn.fail_users = True
        self.assertRaises(RuntimeError, self.make_transfer().pull_db_users, conn)
        self.assertEqual(conn.cursor_closes, 1)

    def test_missing_node_record_is_not_an_empty_user_snapshot(self):
        conn = SelectConnection()
        conn.node = None
        self.assertRaises(ValueError, self.make_transfer(True).pull_db_users, conn)

    def test_failed_fetch_keeps_listeners_until_a_real_empty_snapshot(self):
        conn = SelectConnection()
        conn.responses = [[(PORT, 0, 0, 100, 'test', 1)],
                          RuntimeError('simulated interrupted result fetch'), []]
        closed, snapshots = [], []
        pool = Namespace(
            tcp_servers_pool={PORT: Namespace(_config={'password': b'test'})},
            tcp_ipv6_servers_pool={}, thread=Namespace(is_alive=lambda: True),
            update_mu_users=lambda *args: None, stop=lambda: None,
            get_servers_transfer=lambda: {})

        def close(port, next_tick=True):
            closed.append(port)
            pool.tcp_servers_pool.pop(port, None)

        pool.cb_del_server = close
        pool.server_is_run = lambda port: int(port in pool.tcp_servers_pool)
        pool.server_run_status = lambda port: port in pool.tcp_servers_pool
        self.patch_pool(pool)
        self.patch(db_transfer, 'load_config', lambda: None)
        self.patch(db_transfer, 'get_config', lambda: Namespace(UPDATE_TIME=0))
        self.patch(db_transfer.shell, 'log_shadowsocks_version', lambda: None)
        self.patch(db_transfer.shell, 'get_config', lambda local: {
            'additional_ports_only': False, 'additional_ports': {}})
        self.patch(db_transfer.importloader, 'load', lambda name: Namespace(isTurnOn=lambda row: True))
        self.patch(socket, 'setdefaulttimeout', lambda value: None)
        transfer = self.make_transfer()
        transfer.load_cfg = lambda: None
        transfer.push_db_all_user = lambda: None
        transfer.flush_all_user = lambda: None
        transfer.pull_db_all_user = lambda: transfer.pull_db_users(conn)

        def wait(delay):
            snapshots.append(list(closed))
            return len(snapshots) == 3

        transfer.event = Namespace(wait=wait)
        db_transfer.TransferBase.thread_db(lambda: transfer)
        self.assertEqual(snapshots, [[], [], [PORT]])


class ActualConfigReloadRegressionTest(ManagementTestCase):
    def setUp(self):
        ManagementTestCase.setUp(self)
        self.user_module = sys.modules.pop('userapiconfig', None)
        sys.path.insert(0, self.tempdir)
        self.patch(configloader, 'g_config', configloader.g_config)
        if hasattr(configloader, '_selected_module'):
            self.patch(configloader, '_selected_module', None)
        self.path = os.path.join(self.tempdir, 'userapiconfig.py')

    def tearDown(self):
        sys.path.remove(self.tempdir)
        sys.modules.pop('userapiconfig', None)
        if self.user_module is not None:
            sys.modules['userapiconfig'] = self.user_module
        ManagementTestCase.tearDown(self)

    def write_module(self, source):
        with open(self.path, 'w') as stream:
            stream.write(source)
        try:
            import importlib
            importlib.invalidate_caches()
        except (ImportError, AttributeError):
            pass

    def test_selected_user_config_syntax_error_does_not_fall_back_to_defaults(self):
        self.write_module("UPDATE_TIME = 123\nMYSQL_CONFIG = 'operator-database.json'\n")
        configloader.load_config()
        self.assertEqual(configloader.get_config().UPDATE_TIME, 123)
        self.write_module('UPDATE_TIME = 999\nMYSQL_CONFIG =\n')
        self.assertRaises(SyntaxError, configloader.load_config)
        self.assertEqual(configloader.get_config().UPDATE_TIME, 123)
        self.assertEqual(configloader.get_config().MYSQL_CONFIG, 'operator-database.json')
        self.write_module("UPDATE_TIME = 456\nMYSQL_CONFIG = 'recovered-database.json'\n")
        configloader.load_config()
        self.assertEqual(configloader.get_config().UPDATE_TIME, 456)
        self.assertEqual(configloader.get_config().MYSQL_CONFIG, 'recovered-database.json')

    def test_partial_execution_failure_restores_selected_module_values(self):
        self.write_module("UPDATE_TIME = 123\nMYSQL_CONFIG = 'operator-database.json'\n")
        configloader.load_config()
        self.write_module("UPDATE_TIME = 999\nraise RuntimeError('broken configuration')\n")
        self.assertRaises(RuntimeError, configloader.load_config)
        self.assertEqual(configloader.get_config().UPDATE_TIME, 123)
        self.assertEqual(configloader.get_config().MYSQL_CONFIG, 'operator-database.json')

    def test_present_user_module_import_error_is_not_optional_absence(self):
        self.write_module("raise ImportError('No module named userapiconfig')\n")
        self.assertRaises(ImportError, configloader.load_config)

    def test_absent_optional_user_module_still_uses_default(self):
        configloader.load_config()
        self.assertEqual(configloader.get_config().__name__, 'apiconfig')


class UserShutdownControlTest(ManagementTestCase):
    def setUp(self):
        ManagementTestCase.setUp(self)
        self.old_user = {'port': PORT, 'u': 0, 'd': 0, 'transfer_enable': 100,
                         'passwd': 'test', 'enable': 1}
        self.closed = []
        self.pool = Namespace(
            tcp_servers_pool={PORT: Namespace(_config={'password': b'test'})},
            tcp_ipv6_servers_pool={}, thread=Namespace(is_alive=lambda: True),
            update_mu_users=lambda *args: None, stop=lambda: None,
            get_servers_transfer=lambda: {})

        def close(port, next_tick=True):
            self.closed.append(port)
            self.pool.tcp_servers_pool.pop(port, None)

        self.pool.cb_del_server = close
        self.pool.server_is_run = lambda port: int(port in self.pool.tcp_servers_pool)
        self.pool.server_run_status = lambda port: port in self.pool.tcp_servers_pool
        self.patch_pool(self.pool)
        self.patch(db_transfer.shell, 'get_config', lambda local: {
            'additional_ports_only': False, 'additional_ports': {}})
        self.patch(db_transfer.importloader, 'load', lambda name: Namespace(isTurnOn=lambda row: True))

    def test_disabled_user_is_stopped(self):
        updated = self.old_user.copy()
        updated['enable'] = 0
        db_transfer.TransferBase().del_server_out_of_bound_safe([self.old_user], [updated])
        self.assertEqual(self.closed, [PORT])

    def test_quota_exhausted_user_is_stopped(self):
        updated = self.old_user.copy()
        updated['u'] = 100
        db_transfer.TransferBase().del_server_out_of_bound_safe([self.old_user], [updated])
        self.assertEqual(self.closed, [PORT])

    def test_deleting_the_final_user_reaches_the_synchronizer(self):
        snapshots = []
        old_user = self.old_user

        class Transfer(db_transfer.TransferBase):
            def __init__(self):
                db_transfer.TransferBase.__init__(self)
                self.polls = iter([[old_user], []])
                self.event = Namespace(wait=lambda timeout: len(snapshots) >= 2)

            def push_db_all_user(self):
                pass

            def pull_db_all_user(self):
                return next(self.polls)

            def del_server_out_of_bound_safe(self, before, after):
                snapshots.append((len(before), len(after)))
                return db_transfer.TransferBase.del_server_out_of_bound_safe(self, before, after)

        self.patch(db_transfer, 'load_config', lambda: None)
        self.patch(db_transfer, 'get_config', lambda: Namespace(UPDATE_TIME=0))
        self.patch(db_transfer.shell, 'log_shadowsocks_version', lambda: None)
        self.patch(socket, 'setdefaulttimeout', lambda value: None)
        db_transfer.TransferBase.thread_db(Transfer)
        self.assertEqual(snapshots, [(0, 1), (1, 0)])
        self.assertEqual(self.closed, [PORT])
        self.assertEqual(self.pool.tcp_servers_pool, {})


if __name__ == '__main__':
    unittest.main()
