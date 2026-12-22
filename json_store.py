# -*- coding: utf-8 -*-
"""Cross-process transactions for the local JSON user database.

The sidecar lock is deliberately separate from the replaceable data file.
Every writer must hold it while reading, modifying and replacing the data.
"""

from __future__ import with_statement

import errno
import json
import logging
import os
import stat
import sys
import tempfile
import time
from contextlib import contextmanager


class JsonConflictError(RuntimeError):
    """A caller attempted to save an obsolete whole-file snapshot."""


def canonical_path(path):
    return os.path.realpath(os.path.abspath(path))


@contextmanager
def _lock(path):
    with open(path + '.lock', 'a+b') as lockfile:
        if os.name == 'nt':
            import msvcrt
            lockfile.seek(0, os.SEEK_END)
            if lockfile.tell() == 0:
                lockfile.write(b'\0')
                lockfile.flush()
            lockfile.seek(0)
            msvcrt.locking(lockfile.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lockfile.seek(0)
                msvcrt.locking(lockfile.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lockfile.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lockfile.fileno(), fcntl.LOCK_UN)


def read_json(path, create=False):
    try:
        with open(path, 'rb') as stream:
            rows = json.loads(stream.read().decode('utf8'))
    except IOError as error:
        if not create or error.errno != errno.ENOENT:
            raise
        rows = []
    if not isinstance(rows, list):
        raise ValueError('the user database must contain a JSON array')
    return rows


def _atomic_replace(source, destination):
    attempts = 0
    while True:
        try:
            if hasattr(os, 'replace'):
                os.replace(source, destination)
            elif os.name == 'nt':
                # os.rename cannot replace an existing file on older Python/Windows.
                import ctypes
                try:
                    text_type = unicode
                except NameError:
                    text_type = str
                encoding = sys.getfilesystemencoding() or 'utf8'
                if not isinstance(source, text_type):
                    source = source.decode(encoding)
                if not isinstance(destination, text_type):
                    destination = destination.decode(encoding)
                move = ctypes.windll.kernel32.MoveFileExW
                move.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
                move.restype = ctypes.c_int
                if not move(source, destination, 0x1 | 0x8):
                    raise ctypes.WinError()
            else:
                os.rename(source, destination)
            return
        except OSError as error:
            if (os.name != 'nt' or error.errno not in
                    (errno.EACCES, errno.EPERM) or attempts >= 5):
                raise
            time.sleep(0.01 * (2 ** attempts))
            attempts += 1


_directory_sync_warning = False


def fsync_directory(path):
    """Persist a rename on supported local filesystems, including its directory.

    Unsupported directory synchronization is explicitly reported. Other I/O
    failures propagate even if replacement already happened; durable billing's
    receipt makes that ambiguous outcome safe to retry.
    """
    global _directory_sync_warning
    if os.name == 'nt':
        if not _directory_sync_warning:
            logging.warning('directory fsync is unavailable on Windows; '
                            'power-loss durability is not guaranteed')
            _directory_sync_warning = True
        return
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        os.fsync(descriptor)
    except OSError as error:
        unsupported = (errno.EINVAL, getattr(errno, 'ENOTSUP', errno.EINVAL),
                       getattr(errno, 'EOPNOTSUPP', errno.EINVAL))
        if error.errno not in unsupported:
            raise
        if not _directory_sync_warning:
            logging.warning('directory fsync is unsupported on this filesystem; '
                            'power-loss durability is not guaranteed')
            _directory_sync_warning = True
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _write_json(path, output):
    existing = None
    try:
        existing = os.stat(path)
    except OSError as error:
        if error.errno != errno.ENOENT:
            raise
    descriptor, temporary = tempfile.mkstemp(prefix='.' + os.path.basename(path) + '.',
                                             dir=os.path.dirname(path))
    try:
        if existing is not None:
            if hasattr(os, 'fchown'):
                current = os.fstat(descriptor)
                if (current.st_uid, current.st_gid) != (existing.st_uid, existing.st_gid):
                    os.fchown(descriptor, existing.st_uid, existing.st_gid)
            if hasattr(os, 'fchmod'):
                os.fchmod(descriptor, stat.S_IMODE(existing.st_mode))
            else:
                os.chmod(temporary, stat.S_IMODE(existing.st_mode))
        with os.fdopen(descriptor, 'wb') as stream:
            descriptor = None
            stream.write(output.encode('utf8'))
            stream.flush()
            os.fsync(stream.fileno())
        _atomic_replace(temporary, path)
        temporary = None
        fsync_directory(os.path.dirname(path))
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError as error:
                if error.errno != errno.ENOENT:
                    raise


@contextmanager
def transaction(path, create=False, sync_if_unchanged=False):
    path = canonical_path(path)
    with _lock(path):
        rows = read_json(path, create=create)
        before = json.dumps(rows, sort_keys=True, indent=4, separators=(',', ': '))
        yield rows
        output = json.dumps(rows, sort_keys=True, indent=4, separators=(',', ': '))
        if output != before or (create and not os.path.exists(path)):
            _write_json(path, output)
        elif sync_if_unchanged:
            # A previous replacement may have succeeded before its directory
            # sync failed. Confirm its durability on receipt-only retries too,
            # while retaining the writer lock. Changed files sync in _write_json.
            fsync_directory(os.path.dirname(path))
