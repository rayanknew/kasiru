"""Atomic JSON files with a .bak copy and 0600 permissions (the token table holds real names and keys)."""
import contextlib
import json
import os
import shutil
import sys
import threading

try:
    import fcntl
except ImportError:                 # Windows: one process only
    fcntl = None

_save_lock = threading.Lock()


@contextlib.contextmanager
def locked(path):
    """Between processes: the command line and the server must not rewrite one file at the same time."""
    if fcntl is None:
        yield
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path + ".lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def load(path, default, required=False):
    """A truncated file (interrupted write) falls back to .bak instead of silently returning an empty dict.
    required=True: when the file exists but neither it nor .bak parses, raise instead of returning *default*
    (the token table must never be rebuilt from nothing: counters would restart and restore wrong names)."""
    existed = os.path.exists(path)
    for cand in (path, path + ".bak"):
        try:
            with open(cand, encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            continue
        except Exception as e:  # noqa: BLE001
            print("kasiru: cannot read %s: %s - trying backup" % (cand, e), file=sys.stderr)
    if required and existed:
        raise RuntimeError("kasiru: %s and its .bak are both unreadable; refusing to start with an empty table" % path)
    return default


def save(path, obj):
    with _save_lock:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = "%s.%d.%d.tmp" % (path, os.getpid(), threading.get_ident())
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        if os.path.exists(path):
            try:
                shutil.copy2(path, path + ".bak")      # a copy, so the file itself never disappears, not even for a moment
            except OSError:
                pass
        os.replace(tmp, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
