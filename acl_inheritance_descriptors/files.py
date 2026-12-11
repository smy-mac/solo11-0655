"""Cooperative local publication shared by CLI and library workloads."""
import errno
import fcntl
import hashlib
import os
import stat
from contextlib import contextmanager

from . import ACLError, decode_stream, encode, require
from .text import read_text, write_text

PREFIX = '.acl1-'


@contextmanager
def stable_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb', buffering=0) as source:
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'input_type')
        yield source


def publish(target, input_stat, writer, after_sync=None):
    directory, name = os.path.split(os.fspath(target))
    require(name and name not in ('.', '..') and not name.startswith(PREFIX), 'target_name')
    tag = PREFIX + hashlib.sha256(os.fsencode(name)).hexdigest()
    temporary = tag + '.tmp'
    directory_fd = os.open(directory or '.', os.O_RDONLY | os.O_DIRECTORY)
    try:
        lock = os.open(tag + '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                       0o600, dir_fd=directory_fd)
        try:
            info = os.fstat(lock)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'lock_type')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN):
                    raise ACLError('target_busy') from exc
                raise
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                info = None
            if info is not None:
                require(stat.S_ISREG(info.st_mode), 'target_type')
                require(input_stat is None or not os.path.samestat(info, input_stat), 'same_file')
            try:
                stale = os.stat(temporary, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                require(stat.S_ISREG(stale.st_mode) and stale.st_nlink == 1 and
                        stale.st_uid == os.geteuid(), 'temporary_type')
                os.unlink(temporary, dir_fd=directory_fd)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory_fd)
            replaced = False
            try:
                with os.fdopen(fd, 'wb', buffering=0) as sink:
                    writer(sink)
                    os.fsync(sink.fileno())
                    if after_sync is not None:
                        after_sync()
                try:
                    os.replace(temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
                    replaced = True
                    os.fsync(directory_fd)
                except (OSError, ACLError) as exc:
                    if not replaced:
                        # A deadline can interrupt Python after rename returned from the kernel.
                        try:
                            os.stat(temporary, dir_fd=directory_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            replaced = True
                    if replaced:
                        raise ACLError('publication_unconfirmed') from exc
                    raise
            finally:
                if not replaced:
                    try:
                        os.unlink(temporary, dir_fd=directory_fd)
                    except FileNotFoundError:
                        pass
        finally:
            os.close(lock)
    finally:
        os.close(directory_fd)


def convert(mode, source, target, after_sync=None):
    if mode == 'encode':
        bundle = read_text(source)
        writer = encode
    elif mode == 'decode':
        bundle = decode_stream(source)
        writer = write_text
    else:
        raise ACLError('command')
    publish(target, os.fstat(source.fileno()), lambda sink: writer(bundle, sink), after_sync)
    return bundle
