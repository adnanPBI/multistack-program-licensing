"""Cross-process advisory operation lock for a host-owned private namespace.

Every writer must use the same canonical path. Never unlink a lock file while
any process might use it. The lock file contains no credentials.
"""
import errno
import os
import time
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def namespace_lock(path, timeout=10.0):
    path = Path(path)
    if not path.is_absolute() or not path.parent.is_dir():
        raise ValueError("private absolute lock path required")
    with path.open("a+b") as handle:
        deadline = time.monotonic() + timeout
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
        try:
            yield
        finally:
            if os.name == "nt":
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
