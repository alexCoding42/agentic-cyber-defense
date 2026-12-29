"""Read local systemd-journal entries with native cursor validation."""

import errno
import os
import time
from ctypes import CDLL, POINTER, byref, c_char_p, c_int, c_size_t, c_uint64, c_void_p, string_at

SYSTEMD = CDLL("libsystemd.so.0")
LIBC = CDLL("libc.so.6")
LIBC.free.argtypes = [c_void_p]
LIBC.free.restype = None

for name, arguments in {
    "open": [POINTER(c_void_p), c_int],
    "open_directory": [POINTER(c_void_p), c_char_p, c_int],
    "close": [c_void_p],
    "get_usage": [c_void_p, POINTER(c_uint64)],
    "add_match": [c_void_p, c_char_p, c_size_t],
    "set_data_threshold": [c_void_p, c_size_t],
    "get_fd": [c_void_p],
    "process": [c_void_p],
    "next": [c_void_p],
    "seek_realtime_usec": [c_void_p, c_uint64],
    "seek_cursor": [c_void_p, c_char_p],
    "test_cursor": [c_void_p, c_char_p],
    "get_cursor": [c_void_p, POINTER(c_void_p)],
    "get_realtime_usec": [c_void_p, POINTER(c_uint64)],
    "get_data": [c_void_p, c_char_p, POINTER(c_void_p), POINTER(c_size_t)],
}.items():
    function = getattr(SYSTEMD, f"sd_journal_{name}")
    function.argtypes = arguments
    function.restype = None if name == "close" else c_int

LOCAL_SYSTEM = 1 | 4  # SD_JOURNAL_LOCAL_ONLY | SD_JOURNAL_SYSTEM
INVALIDATE = 2  # A journal file was added, removed, or rotated.
FALCO_UNIT = b"_SYSTEMD_UNIT=falco-modern-bpf.service"

MAX_BATCH_ENTRIES = 32
BATCH_SECONDS = 0.005


def consume_batch(journal, consume):
    """Consume from the selected entry, returning the last cursor/time and next availability.

    The caller owns the transaction and commits its checkpoint before yielding.
    The time budget is checked between entries, never in the middle of one.
    """
    deadline = time.monotonic() + BATCH_SECONDS
    for _ in range(MAX_BATCH_ENTRIES):
        cursor = journal.cursor()
        timestamp_us = journal.realtime()
        consume(journal, cursor, timestamp_us / 1e6)
        available = journal.next()
        if not available or time.monotonic() >= deadline:
            break
    return cursor, timestamp_us, available


def checked(result):
    if result < 0:
        raise OSError(-result, os.strerror(-result))
    return result


class Journal:
    def __init__(self, directory=None, *, match=FALCO_UNIT, data_threshold=0):
        self.handle = c_void_p()
        if directory is None:
            checked(SYSTEMD.sd_journal_open(byref(self.handle), LOCAL_SYSTEM))
        else:
            checked(SYSTEMD.sd_journal_open_directory(byref(self.handle), os.fsencode(directory), 0))
        try:
            usage = c_uint64()
            checked(SYSTEMD.sd_journal_get_usage(self.handle, byref(usage)))
            if not usage.value:
                raise PermissionError("Le journal système est vide ou inaccessible.")
            # Matches on the same journal field are alternatives (ssh.service or sshd.service).
            for expression in (match,) if isinstance(match, bytes) else match:
                checked(SYSTEMD.sd_journal_add_match(self.handle, expression, 0))
            checked(SYSTEMD.sd_journal_set_data_threshold(self.handle, data_threshold))
            checked(SYSTEMD.sd_journal_get_fd(self.handle))  # Initialize notifications for process().
        except BaseException:
            self.close()
            raise

    def close(self):
        SYSTEMD.sd_journal_close(self.handle)

    def invalidated(self):
        return checked(SYSTEMD.sd_journal_process(self.handle)) == INVALIDATE

    def next(self):
        return bool(checked(SYSTEMD.sd_journal_next(self.handle)))

    def seek(self, cursor, since_us):
        """Return (entry available, saved cursor was lost), keeping the next entry selected."""
        if cursor is None:
            checked(SYSTEMD.sd_journal_seek_realtime_usec(self.handle, since_us))
            return self.next(), False
        encoded = cursor.encode("ascii")
        checked(SYSTEMD.sd_journal_seek_cursor(self.handle, encoded))
        if not self.next():
            return False, True
        if not checked(SYSTEMD.sd_journal_test_cursor(self.handle, encoded)):
            return True, True
        return self.next(), False

    def realtime(self):
        usec = c_uint64()
        checked(SYSTEMD.sd_journal_get_realtime_usec(self.handle, byref(usec)))
        return usec.value

    def cursor(self):
        pointer = c_void_p()
        checked(SYSTEMD.sd_journal_get_cursor(self.handle, byref(pointer)))
        try:
            return string_at(pointer).decode("ascii")
        finally:
            LIBC.free(pointer)

    def field(self, name):
        pointer = c_void_p()
        length = c_size_t()
        result = SYSTEMD.sd_journal_get_data(self.handle, name, byref(pointer), byref(length))
        if result == -errno.ENOENT:
            return None
        checked(result)
        value = string_at(pointer.value + len(name) + 1, length.value - len(name) - 1)
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return None
