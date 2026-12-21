# -*- coding: utf-8 -*-
"""Management-thread-only durable billing outbox.

Forwarders never call this module. A checkpoint records sampled counter deltas
before a backend write. Sealed batches are immutable until an idempotent backend
has accepted them. A fresh process uses a new sampling session because relay
counters restart at zero; pending deltas and batch identifiers survive it.
"""

from __future__ import with_statement

import errno
import hashlib
import json
import math
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager

import json_store


IDENTITY_KEY = 'ssr_billing_id'
JSON_RECEIPTS_KEY = '_ssr_billing_receipts'
_TOKEN = re.compile(r'^[0-9a-f]{32}$')
_MAX_COUNTER = (1 << 63) - 1


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def valid_identity(value):
    try:
        return bool(_TOKEN.match(value))
    except TypeError:
        return False


def payload_hash(batch):
    return hashlib.sha256(encode(batch).encode('ascii')).hexdigest()


def _counter(value):
    number = int(value)
    if isinstance(value, bool) or number != value or not 0 <= number <= _MAX_COUNTER:
        raise ValueError('billing counters must be non-negative signed 64-bit integers')
    return number


class BillingJournal(object):
    """One lifetime owner, with SQLite transactions for checkpoints and batches."""

    def __init__(self, path, target):
        self.path = json_store.canonical_path(path)
        self.target = encode(target)
        self._owner = None
        self._db = None
        self.session = uuid.uuid4().hex
        try:
            self._acquire_owner()
            try:
                descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except OSError as error:
                if error.errno != errno.EEXIST:
                    raise
            else:
                os.close(descriptor)
            self._db = sqlite3.connect(self.path, timeout=5)
            mode = self._db.execute('PRAGMA journal_mode=DELETE').fetchone()[0]
            self._db.execute('PRAGMA synchronous=EXTRA')
            synchronous = self._db.execute('PRAGMA synchronous').fetchone()[0]
            if str(mode).lower() != 'delete' or synchronous != 3:
                raise RuntimeError('durable billing requires SQLite DELETE journal mode '
                                   'and synchronous=EXTRA support')
            with self._transaction():
                self._db.execute('CREATE TABLE IF NOT EXISTS metadata '
                                 '(name TEXT PRIMARY KEY, value TEXT NOT NULL)')
                self._db.execute('CREATE TABLE IF NOT EXISTS waiting '
                                 '(port INTEGER NOT NULL, identity TEXT NOT NULL, '
                                 'u INTEGER NOT NULL, d INTEGER NOT NULL, '
                                 'PRIMARY KEY (port, identity))')
                self._db.execute('CREATE TABLE IF NOT EXISTS batches '
                                 '(sequence INTEGER PRIMARY KEY, payload TEXT NOT NULL)')
                version = self._meta('version')
                if version is None:
                    self._set_meta('version', '1')
                    self._set_meta('target', self.target)
                    self._set_meta('journal_id', uuid.uuid4().hex)
                    self._set_meta('next_sequence', '1')
                elif version != '1':
                    raise ValueError('unsupported billing journal version')
                if self._meta('target') != self.target:
                    raise ValueError('billing journal belongs to a different backend; '
                                     'retain its configuration until pending traffic is resolved')
                self.journal_id = self._meta('journal_id')
                if not valid_identity(self.journal_id):
                    raise ValueError('invalid billing journal identifier')
            json_store.fsync_directory(os.path.dirname(self.path))
        except BaseException:
            self.close()
            raise

    def _acquire_owner(self):
        self._owner = open(self.path + '.owner.lock', 'a+b')
        try:
            if os.name == 'nt':
                import msvcrt
                self._owner.seek(0, os.SEEK_END)
                if self._owner.tell() == 0:
                    self._owner.write(b'\0')
                    self._owner.flush()
                self._owner.seek(0)
                msvcrt.locking(self._owner.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._owner.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (IOError, OSError):
            self._owner.close()
            self._owner = None
            raise RuntimeError('billing journal already has an active owner: %s' % self.path)

    @contextmanager
    def _transaction(self):
        self._db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self._db.commit()
        except BaseException:
            self._db.rollback()
            raise

    def _meta(self, name):
        row = self._db.execute('SELECT value FROM metadata WHERE name=?', (name,)).fetchone()
        return row[0] if row is not None else None

    def _set_meta(self, name, value):
        self._db.execute('INSERT OR REPLACE INTO metadata(name,value) VALUES (?,?)',
                         (name, value))

    def checkpoint(self, samples, identities, rebased=None):
        """Atomically accumulate deltas and advance this session's sample baseline.

        The baseline is stored in the same transaction as the delta. Even a
        local commit whose acknowledgement is lost cannot enqueue it twice.
        """
        rebased = rebased or {}
        with self._transaction():
            raw = self._meta('samples')
            previous = json.loads(raw) if raw is not None else {}
            if previous.get('session') != self.session:
                previous = {'session': self.session, 'users': {}}
            users = previous['users']
            for port, sample in samples.items():
                identity = identities.get(port)
                if not valid_identity(identity):
                    continue  # Additional, non-billable listeners have no account.
                upload, download = [_counter(value) for value in sample]
                old = users.get(str(port))
                if old is None or old['identity'] != identity:
                    baseline = rebased.get(port, [0, 0])
                else:
                    baseline = old['sample']
                delta = [upload - baseline[0], download - baseline[1]]
                if min(delta) < 0:
                    raise ValueError('billing counters moved backwards without an identity boundary')
                row = self._db.execute('SELECT u,d FROM waiting WHERE port=? AND identity=?',
                                       (port, identity)).fetchone()
                if delta[0] or delta[1]:
                    pending = row or (0, 0)
                    totals = [_counter(pending[0] + delta[0]), _counter(pending[1] + delta[1])]
                    self._db.execute('INSERT OR REPLACE INTO waiting(port,identity,u,d) '
                                     'VALUES (?,?,?,?)', (port, identity, totals[0], totals[1]))
                users[str(port)] = {'identity': identity, 'sample': [upload, download]}
            current = encode(previous)
            if current != raw:
                self._set_meta('samples', current)

    def reconcile(self, identities):
        """Drop only unsealed traffic for accounts absent from a valid snapshot.

        A sealed batch might already have committed remotely, so it must never
        be rewritten. The backend checks its account tokens during replay.
        """
        discarded = []
        locations = dict((identity, port) for port, identity in identities.items())
        with self._transaction():
            for port, identity, upload, download in self._db.execute(
                    'SELECT port,identity,u,d FROM waiting').fetchall():
                location = locations.get(identity)
                if location is None:
                    self._db.execute('DELETE FROM waiting WHERE port=? AND identity=?',
                                     (port, identity))
                    discarded.append(port)
                elif location != port:
                    existing = self._db.execute('SELECT u,d FROM waiting WHERE port=? AND identity=?',
                                                (location, identity)).fetchone() or (0, 0)
                    totals = [_counter(upload + existing[0]), _counter(download + existing[1])]
                    self._db.execute('INSERT OR REPLACE INTO waiting(port,identity,u,d) VALUES (?,?,?,?)',
                                     (location, identity, totals[0], totals[1]))
                    self._db.execute('DELETE FROM waiting WHERE port=? AND identity=?', (port, identity))
            # Retain the old port's sampled high-water mark through a move.
            # Reconciliation can commit and then lose its acknowledgement;
            # retrying that transition must not enqueue the old source again.
            # A new identity overwrites its port's mark on the next checkpoint,
            # and a new process starts a fresh session. Storage stays port-bounded.
        return discarded

    def forget(self, port, identity=None):
        with self._transaction():
            if identity is None:
                self._db.execute('DELETE FROM waiting WHERE port=?', (port,))
            else:
                self._db.execute('DELETE FROM waiting WHERE port=? AND identity=?', (port, identity))
            raw = self._meta('samples')
            if raw is not None:
                previous = json.loads(raw)
                previous['users'].pop(str(port), None)
                current = encode(previous)
                if current != raw:
                    self._set_meta('samples', current)

    def waiting(self):
        pending = {}
        for port, identity, upload, download in self._db.execute(
                'SELECT port,identity,u,d FROM waiting').fetchall():
            if port in pending:
                raise ValueError('billing accounts moved; accept a fresh user snapshot before sealing')
            pending[port] = {'identity': identity, 'u': upload, 'd': download}
        return pending

    def next_batch(self):
        row = self._db.execute('SELECT payload FROM batches ORDER BY sequence LIMIT 1').fetchone()
        return json.loads(row[0]) if row is not None else None

    def seal(self, ports, rate=1.0, node_id=None, user_ids=None):
        rate = float(rate)
        if rate < 0 or math.isnan(rate) or math.isinf(rate):
            raise ValueError('billing transfer multiplier must be finite and non-negative')
        user_ids = user_ids or {}
        with self._transaction():
            # Keep at most one immutable batch outstanding. New samples continue
            # accumulating in waiting, so an outage cannot create a batch per tick.
            existing = self.next_batch()
            if existing is not None:
                return existing
            entries = []
            for port in sorted(ports):
                row = self._db.execute('SELECT identity,u,d FROM waiting WHERE port=?',
                                       (port,)).fetchone()
                if row is None:
                    continue
                identity, upload, download = row
                entries.append({'port': port, 'identity': identity,
                                'u': upload, 'd': download,
                                'bill_u': _counter(int(upload * rate)),
                                'bill_d': _counter(int(download * rate)),
                                'uid': user_ids.get(port)})
            if not entries:
                return None
            sequence = int(self._meta('next_sequence'))
            batch = {'version': 1, 'journal_id': self.journal_id, 'sequence': sequence,
                     'created_at': int(time.time()), 'rate': rate,
                     'node_id': node_id, 'entries': entries}
            self._db.execute('INSERT INTO batches(sequence,payload) VALUES (?,?)',
                             (sequence, encode(batch)))
            self._set_meta('next_sequence', str(sequence + 1))
            for entry in entries:
                self._db.execute('DELETE FROM waiting WHERE port=? AND identity=?',
                                 (entry['port'], entry['identity']))
        return batch

    def acknowledge(self, batch):
        with self._transaction():
            row = self._db.execute('SELECT payload FROM batches WHERE sequence=?',
                                   (batch['sequence'],)).fetchone()
            if row is not None:
                if row[0] != encode(batch):
                    raise ValueError('immutable billing batch changed before acknowledgement')
                self._db.execute('DELETE FROM batches WHERE sequence=?', (batch['sequence'],))

    def pending_users(self):
        users = set(row[0] for row in self._db.execute('SELECT DISTINCT port FROM waiting').fetchall())
        batch = self.next_batch()
        if batch is not None:
            users.update(entry['port'] for entry in batch['entries'])
        return users

    def close(self):
        if self._db is not None:
            self._db.close()
            self._db = None
        if self._owner is not None:
            # Closing the descriptor releases the process lifetime lock, even
            # on exception; a killed process releases it through the OS too.
            self._owner.close()
            self._owner = None
