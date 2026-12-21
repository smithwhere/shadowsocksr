"""Opt-in real MySQL/MariaDB transaction tests in a disposable local database.

SSR_MYSQL_TEST_CONFIG must name a JSON connection configuration whose database
starts with ssr_test_. SSR_MYSQL_TEST_ALLOW_RESET=1 explicitly authorizes this
test to recreate the user and receipt tables in that disposable database.
"""

import copy
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import configloader
import db_transfer


CONFIG = os.environ.get('SSR_MYSQL_TEST_CONFIG')


class CommitFault:
    def __init__(self, connection, apply):
        self.connection = connection
        self.apply = apply

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def commit(self):
        if self.apply:
            self.connection.commit()
        raise OSError('injected lost commit reply' if self.apply else 'injected before commit')


@unittest.skipUnless(CONFIG, 'set SSR_MYSQL_TEST_CONFIG for an isolated real database')
class BillingSQLIntegrationTests(unittest.TestCase):
    def setUp(self):
        import cymysql
        self.connection_options = json.loads(Path(CONFIG).read_text())
        if (os.environ.get('SSR_MYSQL_TEST_ALLOW_RESET') != '1' or
                not self.connection_options['db'].startswith('ssr_test_') or
                self.connection_options['host'] not in ('127.0.0.1', '::1')):
            self.fail('refusing to reset a database without the local disposable fixture guard')
        options = dict(self.connection_options)
        options['passwd'] = options.pop('password')
        self.connect = lambda: cymysql.connect(**options)
        self.connection = self.connect()
        self.addCleanup(self.connection.close)
        self.connection.autocommit(True)
        self.query('DROP TABLE IF EXISTS ssr_billing_receipt')
        self.query('DROP TABLE IF EXISTS user')
        self.query('CREATE TABLE user (id INTEGER PRIMARY KEY AUTO_INCREMENT, '
                   'port INTEGER NOT NULL UNIQUE, u BIGINT NOT NULL DEFAULT 0, '
                   'd BIGINT NOT NULL DEFAULT 0, t BIGINT NOT NULL DEFAULT 0, '
                   'transfer_enable BIGINT NOT NULL DEFAULT 1099511627776, '
                   "passwd VARCHAR(255) NOT NULL DEFAULT 'test-only', "
                   'enable INTEGER NOT NULL DEFAULT 1, '
                   "method VARCHAR(64) NOT NULL DEFAULT 'aes-128-cfb', "
                   "protocol VARCHAR(64) NOT NULL DEFAULT 'origin', "
                   "obfs VARCHAR(64) NOT NULL DEFAULT 'plain') ENGINE=InnoDB")
        migration = '\n'.join(line for line in (ROOT / 'sql/billing-journal.sql').read_text().splitlines()
                              if not line.lstrip().startswith('--'))
        for statement in migration.split(';'):
            if statement.strip():
                self.query(statement)
        self.port = 18499
        self.query('INSERT INTO user(port) VALUES (%s)', (self.port,))
        self.directory = tempfile.TemporaryDirectory(prefix='ssr-real-billing-')
        self.addCleanup(self.directory.cleanup)
        directory = Path(self.directory.name)
        self.mysql_path = directory / 'mysql.json'
        self.mysql_path.write_text(json.dumps(self.connection_options))
        self.settings = SimpleNamespace(MYSQL_CONFIG=str(self.mysql_path),
                                        API_INTERFACE='legendsockssr',
                                        BILLING_JOURNAL=str(directory / 'journal.sqlite3'))
        patcher = mock.patch.object(configloader, 'g_config', self.settings)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.samples = {self.port: [128, 64]}
        self.pool = SimpleNamespace(get_servers_transfer=lambda: copy.deepcopy(self.samples),
                                    get_force_transfer_users=lambda: set(),
                                    acknowledge_transfer_users=lambda users: None,
                                    exclude_retiring_user=lambda user: None,
                                    cb_del_server=lambda port: None)
        patcher = mock.patch.object(db_transfer.ServerPool, 'get_instance',
                                    staticmethod(lambda: self.pool))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.transfers = []
        self.addCleanup(self.close_transfers)

    def close_transfers(self):
        for transfer in self.transfers:
            transfer.close_billing_journal()

    def query(self, statement, args=None):
        cursor = self.connection.cursor()
        try:
            cursor.execute(statement, args)
            return cursor.fetchall()
        finally:
            cursor.close()

    def transfer(self, cls=db_transfer.Dbv3Transfer):
        transfer = cls()
        self.transfers.append(transfer)
        transfer.configure_billing_journal()
        transfer.pull_db_all_user()
        transfer.pull_ok = True
        return transfer

    def totals(self):
        return tuple(self.query('SELECT u,d FROM user WHERE port=%s', (self.port,))[0])

    def fault_connection(self, transfer, apply):
        original = transfer._billing_connection
        return mock.patch.object(transfer, '_billing_connection',
                                 lambda: CommitFault(original(), apply))

    def test_v2_and_v3_repeated_sample_is_billed_once(self):
        for cls in (db_transfer.DbTransfer, db_transfer.Dbv3Transfer):
            with self.subTest(backend=cls.__name__):
                self.settings.BILLING_JOURNAL = str(Path(self.directory.name) / (cls.__name__ + '.sqlite3'))
                self.query('UPDATE user SET u=0,d=0')
                transfer = self.transfer(cls)
                transfer.force_update_transfer.add(self.port)
                transfer.push_db_all_user()
                transfer.push_db_all_user()
                self.assertEqual(self.totals(), (128, 64))
                transfer.close_billing_journal()

    def test_commit_applied_then_reply_lost_replays_once_after_restart(self):
        transfer = self.transfer()
        transfer.force_update_transfer.add(self.port)
        with self.fault_connection(transfer, apply=True), self.assertRaises(OSError):
            transfer.push_db_all_user()
        self.assertEqual(self.totals(), (128, 64))
        transfer.close_billing_journal()
        self.samples = {}
        restarted = self.transfer()
        restarted.push_db_all_user()
        restarted.push_db_all_user()
        self.assertEqual(self.totals(), (128, 64))
        self.assertEqual(self.query('SELECT COUNT(*) FROM ssr_billing_receipt')[0][0], 1)

    def test_transaction_rollback_leaves_neither_charge_nor_receipt(self):
        transfer = self.transfer()
        transfer.force_update_transfer.add(self.port)
        with self.fault_connection(transfer, apply=False), self.assertRaises(OSError):
            transfer.push_db_all_user()
        self.assertEqual(self.totals(), (0, 0))
        self.assertEqual(self.query('SELECT COUNT(*) FROM ssr_billing_receipt')[0][0], 0)
        transfer.push_db_all_user()
        transfer.push_db_all_user()
        self.assertEqual(self.totals(), (128, 64))

    def test_small_checkpoint_survives_restart_before_sql_batch_threshold(self):
        transfer = self.transfer()
        transfer.push_db_all_user()
        self.assertEqual(self.totals(), (0, 0))
        transfer.close_billing_journal()
        self.samples = {}
        restarted = self.transfer()
        restarted.push_db_all_user()
        self.assertEqual(self.totals(), (128, 64))

    def test_replay_preserves_the_multiplier_of_the_sealed_batch(self):
        cfg = dict(self.connection_options, transfer_mul=2.5)
        self.mysql_path.write_text(json.dumps(cfg))
        transfer = self.transfer()
        transfer.force_update_transfer.add(self.port)
        with self.fault_connection(transfer, apply=False), self.assertRaises(OSError):
            transfer.push_db_all_user()
        transfer.close_billing_journal()
        self.samples = {}
        cfg['transfer_mul'] = 9
        self.mysql_path.write_text(json.dumps(cfg))
        self.transfer().push_db_all_user()
        self.assertEqual(self.totals(), (320, 160))

    def test_deleted_and_recreated_account_rejects_pending_old_batch(self):
        transfer = self.transfer()
        original_id = self.query('SELECT ssr_billing_id FROM user')[0][0]
        transfer.force_update_transfer.add(self.port)
        with self.fault_connection(transfer, apply=False), self.assertRaises(OSError):
            transfer.push_db_all_user()
        transfer.close_billing_journal()
        self.query('DELETE FROM user WHERE port=%s', (self.port,))
        self.query('INSERT INTO user(port) VALUES (%s)', (self.port,))
        self.assertNotEqual(self.query('SELECT ssr_billing_id FROM user')[0][0], original_id)
        self.samples = {}
        restarted = self.transfer()
        restarted.push_db_all_user()
        self.assertEqual(self.totals(), (0, 0))
        self.samples = {self.port: [7, 3]}
        restarted.force_update_transfer.add(self.port)
        restarted.push_db_all_user()
        self.assertEqual(self.totals(), (7, 3))

    def test_postcommit_telemetry_failure_does_not_repeat_accounting(self):
        transfer = self.transfer()
        transfer.force_update_transfer.add(self.port)
        with mock.patch.object(transfer, '_billing_telemetry', side_effect=OSError('test telemetry failure')):
            with self.assertLogs(level='WARNING'):
                transfer.push_db_all_user()
        transfer.push_db_all_user()
        self.assertEqual(self.totals(), (128, 64))
        self.assertEqual(self.query('SELECT COUNT(*) FROM ssr_billing_receipt')[0][0], 1)

    def _move_account_and_reuse_old_port(self, sealed):
        transfer = self.transfer()
        original_id = self.query('SELECT ssr_billing_id FROM user')[0][0]
        if sealed:
            transfer.force_update_transfer.add(self.port)
            with self.fault_connection(transfer, apply=False), self.assertRaises(OSError):
                transfer.push_db_all_user()
        else:
            transfer.push_db_all_user()
        new_port = self.port + 1
        self.query('UPDATE user SET port=%s WHERE port=%s', (new_port, self.port))
        self.query('INSERT INTO user(port) VALUES (%s)', (self.port,))
        self.assertEqual(self.query('SELECT ssr_billing_id FROM user WHERE port=%s',
                                    (new_port,))[0][0], original_id)
        self.samples = {self.port: [128, 64], new_port: [0, 0]}
        transfer.pull_db_all_user()
        transfer.force_update_transfer.update((self.port, new_port))
        transfer.push_db_all_user()
        self.assertEqual(self.query('SELECT u,d FROM user WHERE port=%s', (new_port,))[0], (128, 64))
        self.assertEqual(self.totals(), (0, 0))
        self.samples = {self.port: [135, 67], new_port: [11, 5]}
        transfer.force_update_transfer.update((self.port, new_port))
        transfer.push_db_all_user()
        self.assertEqual(self.query('SELECT u,d FROM user WHERE port=%s', (new_port,))[0], (139, 69))
        self.assertEqual(self.totals(), (7, 3))

    def test_account_port_move_preserves_unsealed_traffic_and_isolates_reuse(self):
        self._move_account_and_reuse_old_port(sealed=False)

    def test_account_port_move_preserves_sealed_traffic_and_isolates_reuse(self):
        self._move_account_and_reuse_old_port(sealed=True)

    def test_restart_replays_small_pending_account_after_port_move_without_manual_force(self):
        transfer = self.transfer()
        transfer.push_db_all_user()
        self.assertEqual(self.totals(), (0, 0))
        transfer.close_billing_journal()
        moved_port = self.port + 1
        self.query('UPDATE user SET port=%s WHERE port=%s', (moved_port, self.port))
        self.samples = {}
        restarted = self.transfer()
        restarted.push_db_all_user()
        self.assertEqual(self.query('SELECT u,d FROM user WHERE port=%s',
                                    (moved_port,))[0], (128, 64))

    def test_new_account_does_not_inherit_nonbillable_source_history(self):
        new_port = self.port + 1
        self.samples[new_port] = [300, 100]
        transfer = self.transfer()
        transfer.force_update_transfer.add(self.port)
        transfer.push_db_all_user()
        self.query('INSERT INTO user(port) VALUES (%s)', (new_port,))
        transfer.pull_db_all_user()
        transfer.force_update_transfer.add(new_port)
        transfer.push_db_all_user()
        self.assertEqual(self.query('SELECT u,d FROM user WHERE port=%s',
                                    (new_port,))[0], (0, 0))
        self.samples[new_port] = [315, 107]
        transfer.force_update_transfer.add(new_port)
        transfer.push_db_all_user()
        self.assertEqual(self.query('SELECT u,d FROM user WHERE port=%s',
                                    (new_port,))[0], (15, 7))
        self.assertEqual(self.totals(), (128, 64))

    def test_missing_receipt_table_rejects_durable_startup(self):
        self.query('DROP TABLE ssr_billing_receipt')
        with self.assertRaises(ValueError):
            self.transfer()

    def test_nontransactional_user_table_rejects_durable_startup(self):
        self.query('ALTER TABLE user ENGINE=MyISAM')
        with self.assertRaises(ValueError):
            self.transfer()

    def test_missing_identity_trigger_rejects_durable_startup(self):
        self.query('DROP TRIGGER ssr_billing_user_insert')
        with self.assertRaises(ValueError):
            self.transfer()

    @unittest.skipUnless(os.environ.get('SSR_MYSQL_TEST_ADMIN_CONFIG'),
                         'requires administrator of the disposable server only')
    def test_unsafe_server_flush_mode_rejects_durable_startup(self):
        import cymysql
        options = json.loads(Path(os.environ['SSR_MYSQL_TEST_ADMIN_CONFIG']).read_text())
        if any(options.get(key) != self.connection_options.get(key)
               for key in ('host', 'port', 'db')):
            self.fail('administrator must target the same disposable local database')
        options['passwd'] = options.pop('password')
        administrator = cymysql.connect(**options)
        cursor = administrator.cursor()
        cursor.execute('SELECT @@GLOBAL.innodb_flush_log_at_trx_commit')
        original = int(cursor.fetchone()[0])
        try:
            cursor.execute('SET GLOBAL innodb_flush_log_at_trx_commit=2')
            with self.assertRaises(ValueError):
                self.transfer()
        finally:
            cursor.execute('SET GLOBAL innodb_flush_log_at_trx_commit=%s', (original,))
            cursor.close()
            administrator.close()


if __name__ == '__main__':
    unittest.main()
