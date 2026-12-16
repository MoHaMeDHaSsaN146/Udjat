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
    """Reentrant thread + OS file lock, shared by web, scheduler and CLI processes.

    The wait is BOUNDED. It used to loop forever with no message, so a scan
    whose predecessor never released the lock sat at "0% complete · starting"
    for 81 minutes with nothing in the UI to explain it (measured 2026-10-31 on
    vw-aspnet-g14g18 scan 8). A caller that cannot get the lock now learns why
    instead of looking like a hung scan.
    """

    #: How long a caller waits for another run of the same project. A scan that
    #: legitimately runs long still holds the lock; the next one gives up after
    #: this and says so.
    WAIT_SECONDS = float(os.environ.get('UDJAT_LOCK_WAIT', '1800'))

    def __init__(self, directory, wait_seconds=None):
        self.directory = directory
        self.thread = threading.RLock()
        self.depth = 0
        self.file = None
        self.wait_seconds = (self.WAIT_SECONDS if wait_seconds is None
                             else float(wait_seconds))

    def __enter__(self):
        self.thread.acquire()
        try:
            if self.depth == 0:
                self.file = (self.directory / '.run.lock').open('a+b')
                self.file.seek(0, 2)
                if self.file.tell() == 0:
                    self.file.write(b'0')
                    self.file.flush()
                deadline = time.monotonic() + self.wait_seconds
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
                        if time.monotonic() >= deadline:
                            raise RuntimeError(
                                f'project is busy: another run still holds '
                                f'{self.directory / ".run.lock"} after '
                                f'{self.wait_seconds:.0f}s. Wait for it to finish '
                                f'or stop it — this run did not start.') from exc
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
        entry = (status, str(reason))
        # One collector that refuses the same tool for 60 hosts produced 60
        # identical "coverage incomplete" rows (measured 2026-12-13 on
        # truelayer-vdp-scout: waf_detect repeated one 200-character message
        # per host). The first copy is the signal; the repeats are noise.
        if entry not in state:
            state.append(entry)


def mark_recovered(reason: str) -> None:
    """Withdraw a transport refusal that a working fallback already covered.

    The shell records exit 126 as lost coverage the moment it sees the refusal.
    When the collector then does the same work through its own Python path, that
    entry is no longer true — the coverage was re-routed, not lost. Leaving it
    made every scan partial on hosts where dnsx is refused but dnspython
    answers (measured 2026-11-07 on PracticeC: dns_recon reported partial with
    0 findings while its dnspython path was working).
    """
    state = outcome.get()
    if state is None:
        return
    state[:] = [row for row in state
                if not str(row[1]).startswith("tool exited 126")]
    state.append(("note", str(reason)))
