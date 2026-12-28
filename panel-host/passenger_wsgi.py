# -*- coding: utf-8 -*-
"""cPanel Setup Python App / Passenger entry point.

Passenger may load this startup file under the module name ``app``.
A plain ``from app import application`` then imports this very file
again and recurses. Load the real ``app.py`` by file path under a
unique name instead, and register it as ``app`` so sibling modules
(e.g. dns_sales, which does ``import app as master``) share the
same module instance.

Hot reload (round 35): the live LiteSpeed/lswsgi host proved it
does not reliably recycle workers for ``tmp/restart.txt`` or a
startup-script mtime touch, and killing our own worker only earns
503s from LiteSpeed (which may then keep the backend marked down
until a human presses Restart in cPanel). So the worker must not
depend on the host restarting it at all: this wrapper stats the
core modules (inode + size + mtime, throttled) on each request
and, once an update sync has finished, re-executes the new
``app.py`` in-process and swaps the WSGI callable. The next
request after an update therefore serves the new version even if
the host never recycles the worker; the new code's boot/dispatch
journal check then proves health (or rolls back) exactly as a
fresh worker would. A broken new tree never replaces the serving
one: the old callable keeps answering and the reload retries when
the files change again. While the updater's journal says
``syncing`` the tree is half-written and reload is deferred.
Set ``RMD_DISABLE_HOT_RELOAD=1`` to opt out (manual restarts).
"""
import glob
import importlib.util
import json
import os
import sys
import threading
import time

_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if _BASE_DIR not in sys.path:
    sys.path.insert(0, _BASE_DIR)

_CORE_MODULES = ("app.py", "dns_sales.py", "miniapp.py",
                 "gateways.py")
_SIBLING_MODULES = ("dns_sales", "miniapp", "gateways")
_CHECK_INTERVAL_SECONDS = 1.0
_FAILED_RETRY_SECONDS = 10.0


def _signature(base_dir):
    """(ino, size, mtime_ns) per core module, None when missing.

    The updater syncs by rename, so the inode changes even though
    it preserves the zip's timestamps (copystat) -- an mtime-only
    check would miss the new tree entirely, which is exactly how
    the old worker kept serving the old version."""
    result = []
    for name in _CORE_MODULES:
        try:
            stat = os.stat(os.path.join(base_dir, name))
            result.append((stat.st_ino, stat.st_size,
                           stat.st_mtime_ns))
        except OSError:
            result.append(None)
    return tuple(result)


def _journal_paths(base_dir):
    """Candidate updater journal locations (mirrors app.py's
    db_path resolution: RMD_DB_PATH, else ~/panel-data, else
    <install>/data)."""
    candidates = []
    db_path = os.environ.get("RMD_DB_PATH") or ""
    if db_path:
        candidates.append(os.path.join(
            os.path.dirname(os.path.abspath(db_path)),
            ".rmd-update-journal.json"))
    home = os.path.expanduser("~")
    if home and os.path.isdir(home):
        candidates.append(os.path.join(
            home, "panel-data", ".rmd-update-journal.json"))
    candidates.append(os.path.join(
        base_dir, "data", ".rmd-update-journal.json"))
    candidates.append(os.path.join(
        base_dir, "panel-data", ".rmd-update-journal.json"))
    seen = []
    for path in candidates:
        if path not in seen:
            seen.append(path)
    return seen


def _sync_in_progress(base_dir):
    """True while the updater journal says a sync is mid-flight
    (the code tree is half-written; never reload it)."""
    for path in _journal_paths(base_dir):
        try:
            with open(path, encoding="utf-8") as fh:
                journal = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(journal, dict) and \
                journal.get("state") == "syncing":
            return True
    return False


def _clear_bytecode_cache(base_dir):
    """Drop cached bytecode for the core modules.

    SourceFileLoader validates a .pyc by source mtime+size, and
    the updater preserves zip timestamps (copystat): a new
    module with the same size and a preserved mtime would
    silently execute the OLD bytecode -- in a fresh worker just
    as much as in a hot reload. Never let the cache decide
    which version serves."""
    for name in _CORE_MODULES:
        stem = name[:-3]
        for cached in glob.glob(os.path.join(
                base_dir, "__pycache__", stem + ".*.pyc")):
            try:
                os.remove(cached)
            except OSError:
                pass


class _ReloadingApplication:
    """WSGI callable that swaps in a freshly imported app.py
    when the core modules on disk change (see module docstring).
    Single-flight and non-blocking: while one thread reloads,
    other requests keep serving on the old code instead of
    queueing behind the import (or deadlocking against a
    hairpin probe the new code's boot may make)."""

    def __init__(self, base_dir=_BASE_DIR):
        self._base_dir = base_dir
        self._lock = threading.Lock()
        self._lock_pid = os.getpid()
        self._counter = 0
        self._checked_at = 0.0
        self._failed_signature = None
        self._failed_at = 0.0
        self._module = None
        self._callable = None
        self._signature = None
        self._load(_signature(base_dir))

    def _load(self, signature):
        """Import app.py fresh and swap it in. Raises on failure,
        leaving the previous module/callable (and sys.modules)
        exactly as they were."""
        self._counter += 1
        name = "rmd_panel_app_%d_%d" % (os.getpid(),
                                        self._counter)
        spec = importlib.util.spec_from_file_location(
            name, os.path.join(self._base_dir, "app.py"))
        module = importlib.util.module_from_spec(spec)
        old_module = self._module
        old_siblings = {sibling: sys.modules.get(sibling)
                        for sibling in _SIBLING_MODULES}
        # Register before exec so sibling modules imported during
        # or after the load bind to THIS app instance; evict the
        # old siblings so their next import rebinds too (an old
        # dns_sales holding the old app would keep serving old
        # sales logic beside the new panel).
        sys.modules[name] = module
        sys.modules["app"] = module
        for sibling in _SIBLING_MODULES:
            sys.modules.pop(sibling, None)
        _clear_bytecode_cache(self._base_dir)
        try:
            # Compile from source, never from a .pyc (see
            # _clear_bytecode_cache): the file on disk is the
            # version that must serve.
            app_path = os.path.join(self._base_dir, "app.py")
            with open(app_path, "rb") as fh:
                source = fh.read()
            exec(compile(source, app_path, "exec"),
                 module.__dict__)
            callable_ = module.application
            if not callable(callable_):
                raise TypeError("app.application is not callable")
        except Exception:
            sys.modules.pop(name, None)
            if old_module is not None:
                sys.modules["app"] = old_module
            else:
                sys.modules.pop("app", None)
            for sibling, previous in old_siblings.items():
                if previous is not None:
                    sys.modules[sibling] = previous
            raise
        self._module = module
        self._callable = callable_
        self._signature = signature
        self._failed_signature = None

    def _maybe_reload(self):
        if os.environ.get("RMD_DISABLE_HOT_RELOAD") == "1":
            return
        if self._lock_pid != os.getpid():
            # Passenger may import (and fork) before the first
            # request; never inherit a possibly-locked lock.
            self._lock = threading.Lock()
            self._lock_pid = os.getpid()
            self._checked_at = 0.0
        now = time.monotonic()
        if now - self._checked_at < _CHECK_INTERVAL_SECONDS:
            return
        self._checked_at = now
        signature = _signature(self._base_dir)
        if signature == self._signature:
            return
        if signature == self._failed_signature and \
                now - self._failed_at < _FAILED_RETRY_SECONDS:
            return
        if _sync_in_progress(self._base_dir):
            return
        if not self._lock.acquire(blocking=False):
            return  # another thread is reloading; serve old
        try:
            # Re-check inside the lock: the tree (or the journal)
            # may have moved again while we waited for it.
            signature = _signature(self._base_dir)
            if signature == self._signature or \
                    _sync_in_progress(self._base_dir):
                return
            try:
                self._load(signature)
            except Exception:
                # Broken new tree: keep serving the old version.
                # The pending-health deadline in the old code
                # rolls the files back, which changes the
                # signature again and reloads the restored tree.
                self._failed_signature = signature
                self._failed_at = time.monotonic()
        finally:
            self._lock.release()

    def __call__(self, environ, start_response):
        self._maybe_reload()
        return self._callable(environ, start_response)


application = _ReloadingApplication()
