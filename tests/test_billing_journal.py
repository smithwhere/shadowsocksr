# -*- coding: utf-8 -*-
"""Durable billing fault regressions, with no network or user database."""

from __future__ import with_statement

import copy
import errno
import json
import os
import shutil
import subprocess
import struct
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import db_transfer
import json_store
import mujson_mgr

PORT = 18388


class Namespace(object):
    def __init__(self, **values):
        self.__dict__.update(values)


class DurableJsonBillingTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix='ssr-durable-billing-')
        self.path = os.path.join(self.directory, 'mudb.json')
        with open(self.path, 'w') as stream:
            json.dump([{'user': 'first', 'passwd': 'local-test-only',
                        'port': PORT, 'u': 0, 'd': 0}], stream)
        self.config = Namespace(MUDB_FILE=self.path, BILLING_DURABLE=True)
        self.samples = {PORT: [128, 64]}
        self.previous_config = db_transfer.get_config
        self.previous_pool = db_transfer.ServerPool.__dict__['get_instance']
        db_transfer.get_config = lambda: self.config
        self.pool = Namespace(get_servers_transfer=lambda: copy.deepcopy(self.samples))
        db_transfer.ServerPool.get_instance = staticmethod(lambda: self.pool)
        self.transfers = []

    def tearDown(self):
        for transfer in self.transfers:
            if hasattr(transfer, 'close_billing_journal'):
                transfer.close_billing_journal()
        db_transfer.get_config = self.previous_config
        db_transfer.ServerPool.get_instance = self.previous_pool
        shutil.rmtree(self.directory)

    def transfer(self):
        transfer = db_transfer.MuJsonTransfer()
        # This compatibility branch lets the same fault reproduction run
        # against the original source, where durability does not yet exist.
        if hasattr(transfer, 'configure_billing_journal'):
            transfer.configure_billing_journal()
        transfer.pull_db_all_user()
        transfer.pull_ok = True
        self.transfers.append(transfer)
        return transfer

    def counters(self):
        row = json_store.read_json(self.path)[0]
        return [row['u'], row['d']]

    def fail_user_write(self, transfer):
        replace = json_store._atomic_replace
        def fail_replace(source, destination):
            raise IOError(errno.ENOSPC, 'simulated full user-database filesystem')
        json_store._atomic_replace = fail_replace
        try:
            self.assertRaises(IOError, transfer.push_db_all_user)
        finally:
            json_store._atomic_replace = replace

    def test_failed_write_checkpoint_survives_restart_with_reset_pool(self):
        first = self.transfer()
        replace = json_store._atomic_replace
        def fail_replace(source, destination):
            raise IOError(errno.ENOSPC, 'simulated full user-database filesystem')
        json_store._atomic_replace = fail_replace
        try:
            self.assertRaises(IOError, first.push_db_all_user)
        finally:
            json_store._atomic_replace = replace
        if hasattr(first, 'close_billing_journal'):
            first.close_billing_journal()
        self.samples = {}
        restarted = self.transfer()
        restarted.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64],
                         'a durable pending sample must outlive the process counters')

    def test_replace_succeeded_but_acknowledgement_lost_does_not_bill_twice(self):
        transfer = self.transfer()
        replace = json_store._atomic_replace
        def replace_then_raise(source, destination):
            replace(source, destination)
            raise IOError(errno.EIO, 'simulated lost replacement acknowledgement')
        json_store._atomic_replace = replace_then_raise
        try:
            self.assertRaises(IOError, transfer.push_db_all_user)
        finally:
            json_store._atomic_replace = replace
        self.assertEqual(self.counters(), [128, 64])
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64],
                         'the counter update and its receipt must commit together')

    def test_failed_directory_sync_cannot_acknowledge_duplicate_receipt_early(self):
        transfer = self.transfer()
        sync = json_store.fsync_directory
        def fail_sync(path):
            raise IOError(errno.EIO, 'simulated persistent directory sync failure')
        json_store.fsync_directory = fail_sync
        try:
            self.assertRaises(IOError, transfer.push_db_all_user)
            self.assertEqual(self.counters(), [128, 64])
            self.assertRaises(IOError, transfer.push_db_all_user)
            self.assertEqual(transfer._billing_journal.pending_users(), set([PORT]))
        finally:
            json_store.fsync_directory = sync
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64])
        self.assertEqual(transfer._billing_journal.pending_users(), set())

    def test_successful_json_write_uses_one_parent_directory_barrier(self):
        transfer = self.transfer()
        sync = json_store.fsync_directory
        synchronized = []
        def record_sync(path):
            synchronized.append(path)
            sync(path)
        json_store.fsync_directory = record_sync
        try:
            transfer.push_db_all_user()
        finally:
            json_store.fsync_directory = sync
        self.assertEqual(self.counters(), [128, 64])
        self.assertEqual(synchronized, [self.directory],
                         'a successful atomic replacement already synchronizes its directory')

    def test_repeated_forget_does_not_rewrite_identical_sqlite_metadata(self):
        transfer = self.transfer()
        transfer.push_db_all_user()
        journal = transfer._billing_journal
        journal.forget(PORT)
        changes = journal._db.total_changes
        journal.forget(PORT)
        self.assertEqual(journal._db.total_changes, changes,
                         'repeated account cleanup must not dirty identical sample metadata')
        self.assertEqual(self.counters(), [128, 64])

    def test_abrupt_process_exit_after_checkpoint_replays_pending_batch(self):
        code = """
import copy, os, sys
sys.path.insert(0, sys.argv[1])
import db_transfer
class Config(object):
    MUDB_FILE = sys.argv[2]
db_transfer.get_config = lambda: Config()
class Pool(object):
    def get_servers_transfer(self):
        return {18388: [128, 64]}
db_transfer.ServerPool.get_instance = staticmethod(lambda: Pool())
transfer = db_transfer.MuJsonTransfer()
transfer.configure_billing_journal()
transfer.pull_db_all_user()
transfer.pull_ok = True
transfer._apply_billing_batch = lambda batch: os._exit(23)
transfer.push_db_all_user()
raise AssertionError('the checkpoint did not reach the backend boundary')
"""
        child = subprocess.Popen([sys.executable, '-c', code, ROOT, self.path],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        output, errors = child.communicate(timeout=15)
        self.assertEqual(child.returncode, 23, (output, errors))
        self.assertEqual(self.counters(), [0, 0])
        self.samples = {}
        restarted = self.transfer()
        restarted.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64])
        restarted.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64])

    def test_live_owner_prevents_a_second_process_from_using_the_journal(self):
        first = self.transfer()
        code = """
import sys
sys.path.insert(0, sys.argv[1])
import db_transfer
class Config(object):
    MUDB_FILE = sys.argv[2]
db_transfer.get_config = lambda: Config()
transfer = db_transfer.MuJsonTransfer()
try:
    transfer.configure_billing_journal()
except RuntimeError as error:
    assert 'active owner' in str(error), error
    sys.exit(0)
raise AssertionError('a second process acquired an owned journal')
"""
        child = subprocess.Popen([sys.executable, '-c', code, ROOT, self.path],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        output, errors = child.communicate(timeout=15)
        self.assertEqual(child.returncode, 0, (output, errors))
        first.close_billing_journal()
        self.transfer().push_db_all_user()
        self.assertEqual(self.counters(), [128, 64])

    def test_journal_write_failure_prevents_backend_update_and_retries(self):
        transfer = self.transfer()
        journal = transfer._billing_journal
        original = journal._db
        journal._db = CommitFault(original, after=False)
        try:
            self.assertRaises(IOError, transfer.push_db_all_user)
            self.assertEqual(self.counters(), [0, 0])
            transfer.push_db_all_user()
            self.assertEqual(self.counters(), [128, 64])
        finally:
            journal._db = original

    def test_lost_local_checkpoint_acknowledgement_does_not_enqueue_twice(self):
        transfer = self.transfer()
        journal = transfer._billing_journal
        original = journal._db
        journal._db = CommitFault(original, after=True)
        try:
            self.assertRaises(IOError, transfer.push_db_all_user)
            self.assertEqual(self.counters(), [0, 0])
            transfer.push_db_all_user()
            self.assertEqual(self.counters(), [128, 64])
        finally:
            journal._db = original

    def test_local_acknowledgement_failure_replays_old_batch_before_new_bytes(self):
        transfer = self.transfer()
        journal = transfer._billing_journal
        acknowledge = journal.acknowledge
        def fail_acknowledge(batch):
            raise IOError(errno.EIO, 'simulated local acknowledgement failure')
        journal.acknowledge = fail_acknowledge
        try:
            self.assertRaises(IOError, transfer.push_db_all_user)
        finally:
            journal.acknowledge = acknowledge
        self.assertEqual(self.counters(), [128, 64])
        self.samples = {PORT: [140, 70]}
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [140, 70])
        self.assertEqual(journal.pending_users(), set())

    def test_duplicate_and_older_replays_do_not_change_committed_counters(self):
        transfer = self.transfer()
        batches = []
        apply_batch = transfer._apply_billing_batch
        def capture_and_apply(batch):
            batches.append(copy.deepcopy(batch))
            apply_batch(batch)
        transfer._apply_billing_batch = capture_and_apply
        transfer.push_db_all_user()
        apply_batch(batches[0])
        self.samples = {PORT: [140, 70]}
        transfer.push_db_all_user()
        apply_batch(batches[0])
        apply_batch(batches[1])
        self.assertEqual(self.counters(), [140, 70])
        row = json_store.read_json(self.path)[0]
        self.assertEqual(len(row['_ssr_billing_receipts']), 1)

    def test_deleted_recreated_identical_credentials_do_not_receive_old_batch(self):
        transfer = self.transfer()
        old_identity = json_store.read_json(self.path)[0]['ssr_billing_id']
        self.fail_user_write(transfer)
        with json_store.transaction(self.path) as rows:
            rows[:] = [{'user': 'first', 'passwd': 'local-test-only',
                        'port': PORT, 'u': 0, 'd': 0}]
        transfer.pull_db_all_user()
        new_identity = json_store.read_json(self.path)[0]['ssr_billing_id']
        self.assertNotEqual(old_identity, new_identity)
        self.samples = {PORT: [138, 68]}
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [10, 4])
        self.assertEqual(transfer._billing_journal.pending_users(), set())

    def test_confirmed_deletion_discards_old_account_without_hanging_final_flush(self):
        transfer = self.transfer()
        self.fail_user_write(transfer)
        with json_store.transaction(self.path) as rows:
            rows[:] = []
        transfer.pull_db_all_user()
        transfer.flush_all_user()
        self.assertEqual(json_store.read_json(self.path), [])
        self.assertEqual(transfer._billing_journal.pending_users(), set())

    def assert_moved_account_keeps_pending_bytes(self, sealed):
        transfer = self.transfer()
        if sealed:
            self.fail_user_write(transfer)
        else:
            journal = transfer._billing_journal
            seal = journal.seal
            def fail_before_sealing(*args, **kwargs):
                raise IOError(errno.EIO, 'simulated interruption before batch sealing')
            journal.seal = fail_before_sealing
            try:
                self.assertRaises(IOError, transfer.push_db_all_user)
            finally:
                journal.seal = seal
        with json_store.transaction(self.path) as rows:
            rows[0]['port'] = PORT + 1
            rows.append({'user': 'replacement', 'passwd': 'different',
                         'port': PORT, 'u': 0, 'd': 0})
        transfer.pull_db_all_user()
        # Lifetime totals at the old port include the frozen old generation.
        self.samples = {PORT: [138, 68], PORT + 1: [20, 5]}
        transfer.push_db_all_user()
        rows = dict((row['user'], row) for row in json_store.read_json(self.path))
        self.assertEqual([rows['first']['u'], rows['first']['d']], [148, 69])
        self.assertEqual([rows['replacement']['u'], rows['replacement']['d']], [10, 4])
        self.assertEqual(transfer._billing_journal.pending_users(), set())

    def test_sealed_batch_follows_account_port_move_and_old_port_reuse(self):
        self.assert_moved_account_keeps_pending_bytes(sealed=True)

    def test_unsealed_sample_follows_account_port_move_and_old_port_reuse(self):
        self.assert_moved_account_keeps_pending_bytes(sealed=False)

    def test_account_swap_preserves_both_waiting_totals(self):
        with json_store.transaction(self.path) as rows:
            rows.append({'user': 'second', 'passwd': 'other',
                         'port': PORT + 1, 'u': 0, 'd': 0})
        self.samples[PORT + 1] = [256, 32]
        transfer = self.transfer()
        journal = transfer._billing_journal
        seal = journal.seal
        def fail_before_sealing(*args, **kwargs):
            raise IOError(errno.EIO, 'simulated interruption before batch sealing')
        journal.seal = fail_before_sealing
        try:
            self.assertRaises(IOError, transfer.push_db_all_user)
        finally:
            journal.seal = seal
        with json_store.transaction(self.path) as rows:
            rows[0]['port'], rows[1]['port'] = rows[1]['port'], rows[0]['port']
        transfer.pull_db_all_user()
        self.samples = {PORT: [138, 68], PORT + 1: [276, 37]}
        transfer.push_db_all_user()
        rows = dict((row['user'], row) for row in json_store.read_json(self.path))
        self.assertEqual([rows['first']['u'], rows['first']['d']], [148, 69])
        self.assertEqual([rows['second']['u'], rows['second']['d']], [266, 36])

    def test_lost_move_reconciliation_ack_does_not_enqueue_old_sample_again(self):
        transfer = self.transfer()
        self.fail_user_write(transfer)
        with json_store.transaction(self.path) as rows:
            rows[0]['port'] = PORT + 1
        journal = transfer._billing_journal
        reconcile = journal.reconcile
        def reconcile_then_raise(identities):
            reconcile(identities)
            raise IOError(errno.EIO, 'simulated lost account-reconciliation acknowledgement')
        journal.reconcile = reconcile_then_raise
        try:
            self.assertRaises(IOError, transfer.pull_db_all_user)
        finally:
            journal.reconcile = reconcile
        transfer.pull_db_all_user()
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64])

    def test_account_move_freezes_shared_generation_before_durable_checkpoint(self):
        from test_identity_regressions import shared_relay
        from test_management_regressions import empty_pool
        from shadowsocks import tcprelay
        relay = shared_relay(tcprelay.TCPRelay)
        try:
            uid = struct.pack('<I', PORT)
            relay.add_user(uid, {'password': 'local-test-only'})
            relay.add_transfer_u(uid, 128)
            relay.add_transfer_d(uid, 64)
            self.pool = empty_pool()
            self.pool.tcp_servers_pool[19000] = relay
            transfer = self.transfer()
            with json_store.transaction(self.path) as rows:
                rows[0]['port'] = PORT + 1
            journal = transfer._billing_journal
            checkpoint = journal.checkpoint
            def forwarding_during_checkpoint(samples, identities, rebased=None):
                checkpoint(samples, identities, rebased)
                relay.add_transfer_u(uid, 17)
                relay.add_transfer_d(uid, 3)
            journal.checkpoint = forwarding_during_checkpoint
            try:
                transfer.pull_db_all_user()
            finally:
                journal.checkpoint = checkpoint
            frozen = self.pool.get_servers_transfer()[PORT]
            transfer.push_db_all_user()
            self.assertEqual(self.counters(), [128, 64])
            self.assertEqual(self.counters(), frozen,
                             'no old-generation bytes may appear after the final move sample')
        finally:
            relay.close()

    def test_new_account_excludes_historical_nonbillable_source_and_late_old_tail(self):
        from test_management_regressions import CounterRelay, empty_pool
        self.pool = empty_pool()
        old = CounterRelay(PORT + 1, upload=300)
        old.download = 100
        self.pool.tcp_servers_pool[PORT + 1] = old
        transfer = self.transfer()
        transfer.push_db_all_user()
        with json_store.transaction(self.path) as rows:
            rows.append({'user': 'introduced', 'passwd': 'same-source',
                         'port': PORT + 1, 'u': 0, 'd': 0})
        transfer.pull_db_all_user()
        transfer.push_db_all_user()
        row = json_store.read_json(self.path)[1]
        self.assertEqual([row['u'], row['d']], [0, 0])
        self.assertTrue(old._closed, 'the previous unbilled source must leave the new identity')
        old.upload += 900
        old.download += 500
        old.finish_close()
        new = CounterRelay(PORT + 1, upload=10)
        new.download = 4
        self.pool.tcp_servers_pool[PORT + 1] = new
        transfer.push_db_all_user()
        row = json_store.read_json(self.path)[1]
        self.assertEqual([row['u'], row['d']], [10, 4])

    def manager(self):
        manager = mujson_mgr.MuMgr.__new__(mujson_mgr.MuMgr)
        manager.config_path = self.path
        manager.data = mujson_mgr.MuJsonLoader()
        manager.userinfo = lambda row: 'test account'
        return manager

    def test_json_manager_edit_and_counter_clear_preserve_identity_and_receipts(self):
        transfer = self.transfer()
        transfer.push_db_all_user()
        before = json_store.read_json(self.path)[0]
        manager = self.manager()
        manager.edit({'port': PORT, 'enable': 0})
        manager.clear_ud({'port': PORT})
        after = json_store.read_json(self.path)[0]
        self.assertEqual(after['ssr_billing_id'], before['ssr_billing_id'])
        self.assertEqual(after['_ssr_billing_receipts'], before['_ssr_billing_receipts'])
        self.assertEqual(self.counters(), [0, 0])
        self.samples = {PORT: [138, 68]}
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [10, 4])

    def test_json_manager_add_cannot_copy_old_account_generation(self):
        transfer = self.transfer()
        transfer.push_db_all_user()
        copied = json_store.read_json(self.path)[0]
        copied['port'] = PORT + 1
        copied['user'] = 'second'
        self.manager().add(copied)
        transfer.pull_db_all_user()
        rows = json_store.read_json(self.path)
        self.assertNotEqual(rows[0]['ssr_billing_id'], rows[1]['ssr_billing_id'])
        self.assertNotIn('_ssr_billing_receipts', rows[1])

    def test_json_manager_rejects_replacing_reserved_billing_metadata(self):
        transfer = self.transfer()
        transfer.push_db_all_user()
        before = json_store.read_json(self.path)
        self.assertRaises(ValueError, self.manager().edit,
                          {'port': PORT, 'ssr_billing_id': 'f' * 32})
        self.assertRaises(ValueError, self.manager().edit,
                          {'port': PORT, '_ssr_billing_receipts': {}})
        self.assertEqual(json_store.read_json(self.path), before)

    def test_old_configuration_defaults_to_durable_billing(self):
        del self.config.BILLING_DURABLE
        transfer = self.transfer()
        self.assertIsNotNone(transfer._billing_journal)
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64])

    def test_explicit_legacy_opt_out_remains_available(self):
        self.config.BILLING_DURABLE = False
        transfer = self.transfer()
        self.assertIsNone(transfer._billing_journal)
        transfer.push_db_all_user()
        self.assertEqual(self.counters(), [128, 64])
        self.assertFalse(os.path.exists(self.path + '.billing.sqlite3'))

    def test_string_durability_flag_is_rejected_instead_of_silently_disabling(self):
        self.config.BILLING_DURABLE = 'False'
        self.assertRaises(ValueError, self.transfer)

    def test_live_configuration_cannot_redirect_an_existing_journal(self):
        transfer = self.transfer()
        self.config.BILLING_JOURNAL = os.path.join(self.directory, 'different.sqlite3')
        self.assertRaises(ValueError, transfer.check_billing_configuration)
        self.config.BILLING_JOURNAL = transfer._billing_journal.path
        self.config.MUDB_FILE = os.path.join(self.directory, 'different.json')
        self.assertRaises(ValueError, transfer.check_billing_configuration)

    def test_idle_poll_preserves_optional_panel_heartbeat(self):
        transfer = self.transfer()
        self.samples = {}
        heartbeats = []
        transfer._billing_idle_telemetry = lambda: heartbeats.append('online')
        transfer.push_db_all_user()
        self.assertEqual(heartbeats, ['online'])
        self.assertEqual(self.counters(), [0, 0])

    def test_worker_enables_default_journal_and_refreshes_users_after_write_failure(self):
        self.config.UPDATE_TIME = 0
        del self.config.BILLING_DURABLE
        pulls = []
        polls = []
        class WorkerJson(db_transfer.MuJsonTransfer):
            def __init__(self):
                db_transfer.MuJsonTransfer.__init__(self)
                self.fail_once = True
                self.event = Namespace(wait=self.wait)

            def wait(self, delay):
                polls.append('poll')
                return len(polls) == 2

            def pull_db_all_user(self):
                rows = db_transfer.MuJsonTransfer.pull_db_all_user(self)
                pulls.append(rows)
                return rows

            def _apply_billing_batch(self, batch):
                if self.fail_once:
                    self.fail_once = False
                    raise IOError(errno.ENOSPC, 'simulated transient user write failure')
                return db_transfer.MuJsonTransfer._apply_billing_batch(self, batch)

            def del_server_out_of_bound_safe(self, before, after):
                pass

            def del_servers(self):
                pass

        old_load = db_transfer.load_config
        old_version = db_transfer.shell.log_shadowsocks_version
        old_shell_config = db_transfer.shell.get_config
        old_instance = db_transfer.db_instance
        db_transfer.load_config = lambda: None
        db_transfer.shell.log_shadowsocks_version = lambda: None
        db_transfer.shell.get_config = lambda local: {'additional_ports': {}}
        self.pool.thread = Namespace(is_alive=lambda: True)
        self.pool.stop = lambda: None
        try:
            db_transfer.TransferBase.thread_db(WorkerJson)
        finally:
            db_transfer.load_config = old_load
            db_transfer.shell.log_shadowsocks_version = old_version
            db_transfer.shell.get_config = old_shell_config
            db_transfer.db_instance = old_instance
        self.assertEqual(len(pulls), 2, 'write failure must not prevent a valid user refresh')
        self.assertEqual(self.counters(), [128, 64])
        self.assertTrue(os.path.exists(self.path + '.billing.sqlite3'))


class CommitFault(object):
    """Fault at the actual SQLite commit boundary; SQL execution remains real."""
    def __init__(self, connection, after):
        self.connection = connection
        self.after = after
        self.armed = True

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def commit(self):
        if self.armed:
            self.armed = False
            if self.after:
                self.connection.commit()
            raise IOError(errno.EIO, 'simulated SQLite commit acknowledgement failure')
        self.connection.commit()


if __name__ == '__main__':
    unittest.main()
