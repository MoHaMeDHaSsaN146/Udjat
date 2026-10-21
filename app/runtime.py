"""Per-run context, collector outcomes, and shared project execution locks."""
from __future__ import annotations
from contextvars import ContextVar
from contextlib import contextmanager
import threading
import os
import errno
import time

current = ContextVar('udjat_run', default=None)
outcome = ContextVar('udjat_collector_outcome', default=None)
_locks = {}
_guard = threading.Lock()

class ProjectLock:
    """Reentrant thread + OS file lock, shared by web, scheduler and CLI processes."""
    def __init__(self, directory):
        self.directory = directory
        self.thread = threading.RLock()
        self.depth = 0
        self.file = None

    def __enter__(self):
        self.thread.acquire()
        try:
            if self.depth == 0:
                self.file = (self.directory / '.run.lock').open('a+b')
                self.file.seek(0, 2)
                if self.file.tell() == 0:
                    self.file.write(b'0')
                    self.file.flush()
                while True:
                    self.file.seek(0)
                    try:
                        if os.name == 'nt':
                            import msvcrt
                            msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError as exc:
                        if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                            raise
                        time.sleep(.1)
            self.depth += 1
            return self
        except BaseException:
            if self.file:
                self.file.close()
            self.thread.release()
            raise

    def __exit__(self, *args):
        self.depth -= 1
        try:
            if self.depth == 0:
                self.file.seek(0)
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(self.file, fcntl.LOCK_UN)
                self.file.close()
        finally:
            self.thread.release()

def project_lock(path):
    with _guard:
        return _locks.setdefault(str(path.resolve()), ProjectLock(path.resolve()))

@contextmanager
def run_context(project, scan_id=None, scope_lines=None, session=None):
    """Bind the run; ``session`` names an operator session for authenticated
    crawl coverage (cookie values never enter the context, only the name)."""
    from app.scope import load_scope_lines, validate_lines
    token = current.set({'project': project, 'scan_id': scan_id, 'observed_services': set(),
                         'session': session,
                         'scope': tuple(validate_lines(list(scope_lines)) if scope_lines is not None else load_scope_lines(project.project_dir))})
    try:
        yield current.get()
    finally:
        current.reset(token)

def mark_outcome(status, reason):
    state = outcome.get()
    if state is not None:
        state.append((status, str(reason)))
