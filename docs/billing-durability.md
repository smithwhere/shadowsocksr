# Durable traffic billing

The normal `server.py` management worker now enables a local durable billing
journal by default. Existing configurations without the new settings also use
this default. JSON deployments need a writable, persistent local directory.
MySQL and MariaDB deployments must first apply the reviewed migration described
below. An unsupported database schema stops startup before listeners are
started; the daemon never runs the migration or silently switches to legacy
billing.

## Guarantee and crash window

A successful management-thread checkpoint saves the sampled traffic delta in a
SQLite outbox. Before sending traffic to the backend, the outbox seals an
immutable batch with a persistent journal identifier, increasing sequence
number, account generation tokens, and fixed billed amounts. The backend saves
its receipt together with the counter increments. An ambiguous commit can
therefore be retried using the same batch, including after a daemon restart.

Each durably checkpointed batch is applied at most once. Pending traffic is
retried until the backend accepts it, while the corresponding account still
exists with the same identity. A confirmed account deletion intentionally
discards its unsealed pending traffic; sealed batches remain immutable and the
backend skips entries belonging to deleted or replaced accounts. A reused port
does not inherit the old account's pending traffic.

An account that moves to a different port while retaining its identity keeps
its pending traffic. Unsealed samples follow the account to the new port, and
sealed batches locate the account by its immutable token. Swapping ports or
assigning the vacated port to another account does not transfer the old debt.
When an account is first introduced dynamically on a previously nonbillable
source, that source is closed and its historical counters and late close tail
are excluded from the new account.

**This is not zero-loss packet accounting.** Counters are sampled by the existing
management loop. A process exit can lose bytes forwarded since the last
successful local checkpoint. The window includes `UPDATE_TIME` and management
work or stalls between checkpoints; it is not a hard upper bound of exactly
`UPDATE_TIME` seconds. A failed local checkpoint leaves those new bytes only in
memory until a later checkpoint succeeds. Reducing the update interval changes
management work and the usual sampling window, but does not remove it.

The guarantee assumes intact journal storage, retained backend receipts,
unchanged account identity metadata, and a backend that honors transactions and
storage synchronization. Uncoordinated database restore, lost disks, unsafe
replica failover, editing receipts, and copying a journal into independent active
deployments are outside this guarantee. Hardware power interruption has not been
simulated by the automated fault tests.

## Configuration and persistent files

These settings belong in `userapiconfig.py` alongside the existing API settings:

```python
# Optional: True is the default, including for older configuration files.
BILLING_DURABLE = True

# Optional: choose one stable, writable, persistent local path per daemon.
BILLING_JOURNAL = '/var/lib/shadowsocksr/node-1.billing.sqlite3'
```

If `BILLING_JOURNAL` is omitted or empty, the canonical absolute path is derived
as follows:

| Backend | Default journal path |
| --- | --- |
| `mudbjson` | `MUDB_FILE + '.billing.sqlite3'` |
| MySQL/MariaDB v2 and v3 | `MYSQL_CONFIG + '.billing.sqlite3'` |

The directory must already exist and be writable by the daemon user. New SQLite
files are created with mode `0600`. The process also opens a persistent
`.owner.lock` sidecar and SQLite may create a temporary rollback journal in the
same directory. Keep the directory on persistent local storage with reliable
file locking and synchronization. Do not place it on an ephemeral container
layer. Preserve the JSON user file and its lock sidecar as well.

One process owns a journal for its lifetime. A second process opening the same
path fails immediately. The lock is released by normal close or process exit;
the presence of an unused `.owner.lock` file alone does not mean it is locked.
Never delete that file while an owner is running, because replacing the lock
inode would defeat the ownership rule. Independent daemon instances need
independent journal paths and identities.

Changing the backend target, journal path, or durability mode during a live
reload is rejected and the previous valid configuration is retained. Restart
with the intended configuration after resolving pending traffic. An existing
journal records its backend target and rejects a different target even after a
restart. Credential and TLS configuration can still be reloaded for the same
database target.

An explicit compatibility setting is available:

```python
BILLING_DURABLE = False
```

It emits a warning and restores the original in-memory retry behavior. That mode
can lose pending bytes on process exit and can duplicate an additive SQL update
when a commit succeeds but its acknowledgement is lost. It provides neither of
the new durability guarantees. The value must be a Python boolean; the string
`'False'` is rejected.

## MySQL and MariaDB migration

Review `sql/billing-journal.sql`, back up the database, and apply it once in a
maintenance window using an administrative connection. Do this before starting
the upgraded daemon with durable billing enabled. The script does not convert
the existing `user` table automatically. If it uses MyISAM or another engine,
plan and perform its InnoDB conversion separately. Applying the supplied file
twice is not an idempotent migration.

The migration adds:

1. A unique `user.ssr_billing_id` account-generation token. Existing accounts are
   backfilled. A named `BEFORE INSERT` trigger always creates a fresh token, and
   a named `BEFORE UPDATE` trigger preserves the existing token.
2. An InnoDB `ssr_billing_receipt` table with the composite primary key
   `(journal_id, sequence)`, the immutable batch payload hash, and its application
   timestamp.

The daemon validates both table engines, the required unique indexes, the
visible named identity triggers, and the receipt columns. It also checks that
the server flushes InnoDB commits durably; binary logging, when enabled, must use
durable synchronization too. Missing migration objects, nontransactional
tables, inaccessible trigger metadata, or unsafe commit settings are errors,
with no fallback to unprotected additive updates. The checks do not change
database configuration or privileges.

The installation connection needs the privileges required for `ALTER`, `UPDATE`,
`CREATE TABLE`, and `CREATE TRIGGER`. The daemon connection needs `SELECT` and
`UPDATE` on `user`, `SELECT` and `INSERT` on `ssr_billing_receipt`, visibility of
the named trigger definitions and schema metadata, and the existing permissions
for optional panel statistics. Check trigger-metadata visibility using the
actual daemon account; MySQL/MariaDB may require the `TRIGGER` privilege for that
visibility. Restricted accounts without it are rejected during validation.

If the panel already has triggers on these events, review their interaction
before migration. On older database versions supporting only one trigger per
event and timing, combine their statements carefully and keep the required
named identity triggers and assignments. A panel using `REPLACE` creates a new
account generation; ordinary `UPDATE` preserves it. A panel that updates an old
row in place to represent a different person must use an actual delete/insert
account boundary instead. Changing a password on the same row preserves the
account identity.

A batch transaction locks the matching account rows, inserts the unique receipt,
and updates only rows whose generation tokens still match the captured batch.
All three operations use the same connection and transaction. On retry, an
existing matching receipt suppresses the increments. A conflicting receipt
payload is an error, so altered or reused batch identifiers are not silently
accepted.

The existing small-traffic batching threshold and forced retirement/final flush
behavior remain in use. Small deltas are checkpointed locally even while waiting
for that SQL threshold. Recovered pending users are forced on restart. The
configured traffic multiplier is fixed when a batch is sealed, so retry cannot
reprice a previously attempted batch after a rate change. Unsealed traffic uses
the rate in effect when it is eventually sealed. Best-effort panel statistics
remain outside the receipt transaction; a telemetry failure does not cause
rebilling, and a crash can leave telemetry missing even when billing succeeded.

SQL receipts grow by one row per sealed batch. Do not expire them while any live
journal or restorable backup can replay those batches. A retention policy needs
a coordinated journal/backup retirement procedure; this implementation does not
guess a safe retention period or automatically delete receipts.

## JSON backend and account management

The existing JSON array format is retained. Each account row gains two reserved
metadata fields:

| Field | Purpose |
| --- | --- |
| `ssr_billing_id` | Stable random generation token allocated on the first durable read |
| `_ssr_billing_receipts` | Most recent applied sequence and payload hash for each journal |

The counter increments and receipts are saved in the same locked, atomic file
replacement. Because each journal applies its batches strictly in sequence,
one high-water receipt per journal/account is sufficient. Both the file contents
and the parent-directory entry are synchronized. A retry that finds an existing
receipt still retries the directory synchronization before acknowledging its
local outbox batch; this handles an earlier replacement whose final durability
barrier failed.

The bundled `mujson_mgr.py` preserves these fields during edits and counter
resets, rejects attempts to replace them through `edit`, and strips copied
metadata when adding a new account. Ordinary user information output omits the
internal fields. Clearing `u` and `d` intentionally resets the visible counters;
it does not erase receipts or cause old billed traffic to be added again.

External JSON writers must use the same separate lock and atomic replacement
protocol, preserve the reserved fields during edits, and omit them when creating
a new account. Manually copying a row with its old token or deleting its receipt
metadata defeats account separation or idempotency. Do not restore just the JSON
file or just its journal independently from an older backup without reconciling
their accounting state.

## Storage, shutdown and implementation boundaries

The local journal uses SQLite rollback journals with `synchronous=EXTRA`, and
checks the selected mode at startup. This includes the directory synchronization
needed after rollback-journal deletion. See the upstream
[SQLite synchronous documentation](https://sqlite.org/pragma.html#pragma_synchronous).
For the database server, use `innodb_flush_log_at_trx_commit=1`; with binary
logging enabled also use `sync_binlog=1`. The upstream
[MySQL durability documentation](https://dev.mysql.com/doc/refman/8.4/en/innodb-parameters.html#sysvar_innodb_flush_log_at_trx_commit)
explains why relaxed settings can lose acknowledged transactions and why reliable
device flush behavior is still required.

On filesystems that explicitly do not support directory synchronization, the
JSON helper logs that power-loss durability is unavailable. The process-crash
and idempotent-retry behavior remains, but power-loss durability must not be
claimed for that environment. Native Windows storage and locking behavior has
not been verified by the Linux test runs.

All SQLite transactions, JSON locks and fsync calls, MySQL waits, receipt checks,
and batch replay run on the management thread. This change adds no per-packet
disk access, database query, lock, or polling operation to the TCP/UDP forwarding
path. Slow management storage can delay later checkpoints, user refreshes and
shutdown; it does not turn forwarding into synchronous disk billing. A failed
billing push still permits the worker to attempt a valid user refresh.

Normal shutdown first quiesces the forwarding loop, samples the final stable
counters, and attempts to flush. If the backend remains unavailable, the durable
batch stays in the journal and shutdown reports failure. A later process reuses
the same journal and receipt identity, while starting a new sampling session for
its reset in-memory relay counters.

Custom integrations that instantiate transfer classes directly must call
`configure_billing_journal()` before starting listeners, accept a successful
`pull_db_all_user()` snapshot, and use `push_db_all_user()` for accounting. Direct
calls to the historic low-level `update_all_user()` remain compatibility APIs
and do not acquire durable batch identities. The normal `thread_db()` entrypoint
performs journal setup and cleanup automatically.

## Verification

`tests/test_billing_journal.py` exercises real local SQLite and JSON storage with
injected failures at the commit, replacement, directory-sync and acknowledgement
boundaries. It includes abrupt child-process exit after a durable checkpoint,
recovery with zeroed process counters, cross-process ownership rejection,
duplicate and older replay, deletion/recreation with identical credentials,
metadata preservation, backward configuration handling and the production worker
startup path. Expected injected errors are logged by several tests.

`tests/test_billing_sql_integration.py` is an explicit opt-in integration suite
for a disposable database. Its fixture and configuration must never point at a
production database. It verifies actual transactional rollback, lost commit
acknowledgements, restart recovery, identity triggers, batch rate freezing and
unsupported-schema rejection using the real database driver. See that file for
its required isolated test configuration.
