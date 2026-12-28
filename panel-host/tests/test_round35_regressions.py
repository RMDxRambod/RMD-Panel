# -*- coding: utf-8 -*-
"""Round 35: host update must complete without manual Restart.

Live failure (final, 1.0.89): the host panel auto-update gave
503 twice and never completed without a manual cPanel >
Setup Python App Restart; only after that manual restart and a
third attempt did 1.0.89 come up. Root causes on the real
LiteSpeed/lswsgi path:

- The hop is executed by the OLD code, and the round-34 fix
  (touch restart.txt + startup mtime + /healthz watcher +
  self-recycle) only existed in the target version -- and even
  there it depended on the host recycling the worker, on a
  hairpin probe to the panel's own public domain, and on
  SIGTERM-ing the lswsgi worker (503s, backend marked down).
- Apply ran synchronously inside the admin POST, outlasting
  LiteSpeed's backend timeout (the two 503s); the worker could
  die mid-apply before any watcher was kicked.
- Health confirmation depended on the new worker's one boot
  moment (deferred forever if the apply still held the update
  lock) or on that hairpin probe.

Fix: passenger_wsgi hot-reloads the new core modules
in-process on the next request (inode signature, journal
syncing guard, broken tree keeps old code serving), apply runs
in the background, any request served by the target version
confirms health, the watcher never kills its worker and
enforces the deadline itself, and the probe falls back to a
remembered admin host and loopback+Host. Rollback stays safe
and success is never claimed without proof.

Run from panel-host/:
  python3 -m unittest tests.test_round35_regressions -v
"""

import importlib.util
import re
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
from test_panel_host import login, make_client  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000


def wsgi_call(application, path="/healthz",
              host="panel.shop-one.com"):
    environ = {
        "REQUEST_METHOD": "GET", "PATH_INFO": path,
        "QUERY_STRING": "", "HTTP_HOST": host,
        "SERVER_NAME": host, "SERVER_PORT": "443",
        "wsgi.input": io.BytesIO(b""),
        "wsgi.errors": io.StringIO(),
        "wsgi.version": (1, 0), "wsgi.multithread": True,
        "wsgi.multiprocess": False, "wsgi.run_once": False,
        "wsgi.url_scheme": "https",
        "REMOTE_ADDR": "127.0.0.1",
    }
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = headers

    body = b"".join(application(environ, start_response))
    return captured["status"], body.decode("utf-8", "replace")


class HotReloadWrapperTest(unittest.TestCase):
    """The wrapper alone, with a stub panel: the host never
    recycles the worker, yet the next request serves new code."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rmd-round35-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)
        self.install = os.path.join(self.tmp, "panel-host")
        self.data = os.path.join(self.tmp, "panel-data")
        os.makedirs(self.install)
        os.makedirs(self.data)
        shutil.copy(os.path.join(HERE, "passenger_wsgi.py"),
                    os.path.join(self.install,
                                 "passenger_wsgi.py"))
        self._write_stub("1.0.0")
        self._saved_env = os.environ.get("RMD_DB_PATH")
        os.environ["RMD_DB_PATH"] = os.path.join(
            self.data, "panel.db")
        self._saved_modules = {
            name: sys.modules.get(name)
            for name in ("app", "dns_sales", "miniapp",
                         "gateways")}
        self.addCleanup(self._restore)

    def _restore(self):
        if self._saved_env is None:
            os.environ.pop("RMD_DB_PATH", None)
        else:
            os.environ["RMD_DB_PATH"] = self._saved_env
        for name, module in self._saved_modules.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module

    def _write_stub(self, version, broken=False):
        # Sync-style replace: temp file + rename (new inode),
        # zip-preserved OLD mtime -- exactly what the updater
        # leaves on disk.
        for name, content in (
                ("app.py",
                 "PANEL_VERSION = %r\n"
                 "def application(environ, start_response):\n"
                 "    import dns_sales\n"
                 "    body = (PANEL_VERSION + '/' +\n"
                 "            dns_sales.master.PANEL_VERSION)"
                 ".encode()\n"
                 "    start_response('200 OK', [])\n"
                 "    return [body]\n" % version
                 if not broken else
                 "raise RuntimeError('broken new tree')\n"),
                ("dns_sales.py", "import app as master\n"),
                ("miniapp.py", "# stub\n"),
                ("gateways.py", "# stub\n")):
            target = os.path.join(self.install, name)
            tmp = target + ".tmp-sync"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.utime(tmp, (NOW - 86400, NOW - 86400))
            os.replace(tmp, target)

    def _load_wrapper(self):
        spec = importlib.util.spec_from_file_location(
            "rmd_test_passenger_wsgi",
            os.path.join(self.install, "passenger_wsgi.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # No throttle wait in tests.
        module._CHECK_INTERVAL_SECONDS = 0
        return module

    def _journal(self, state, version="2.0.0"):
        path = os.path.join(self.data,
                            ".rmd-update-journal.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"state": state, "version": version,
                       "install_dir": self.install,
                       "backup_path": "/nonexistent.zip",
                       "deadline": NOW + 600}, fh)
        return path

    def test_next_request_serves_new_code_without_restart(self):
        wrapper = self._load_wrapper()
        status, body = wsgi_call(wrapper.application)
        self.assertEqual((status, body), ("200 OK", "1.0.0/1.0.0"))
        # Update sync lands (pending_health), host ignores every
        # restart trigger, worker is never recycled.
        self._write_stub("2.0.0")
        self._journal("pending_health")
        status, body = wsgi_call(wrapper.application)
        # New app AND new sibling binding (dns_sales.master is
        # the new module, not the old one).
        self.assertEqual((status, body), ("200 OK", "2.0.0/2.0.0"))
        self.assertEqual(sys.modules["app"].PANEL_VERSION,
                         "2.0.0")

    def test_no_reload_while_syncing(self):
        wrapper = self._load_wrapper()
        wsgi_call(wrapper.application)
        self._write_stub("2.0.0")
        journal = self._journal("syncing")
        _status, body = wsgi_call(wrapper.application)
        self.assertEqual(body, "1.0.0/1.0.0")
        # Sync finishes -> pending_health -> reload.
        self._journal("pending_health")
        _status, body = wsgi_call(wrapper.application)
        self.assertEqual(body, "2.0.0/2.0.0")
        os.remove(journal)

    def test_broken_new_tree_keeps_old_serving_then_recovers(self):
        wrapper = self._load_wrapper()
        wsgi_call(wrapper.application)
        self._write_stub("2.0.0", broken=True)
        self._journal("pending_health")
        _status, body = wsgi_call(wrapper.application)
        self.assertEqual(body, "1.0.0/1.0.0")
        self.assertEqual(sys.modules["app"].PANEL_VERSION,
                         "1.0.0")
        # Rollback restores a good tree: signature changes and
        # the restored code is picked up without a restart.
        self._write_stub("1.0.0")
        _status, body = wsgi_call(wrapper.application)
        self.assertEqual(body, "1.0.0/1.0.0")


class RealPanelHotReloadTest(unittest.TestCase):
    """End to end with the real panel code: a pending-health
    update on disk is served and proven by the next request,
    with no host restart at all (the live 1.0.89 path)."""

    def test_pending_update_served_and_proven_next_request(self):
        tmp = tempfile.mkdtemp(prefix="rmd-round35-real-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        install = os.path.join(tmp, "panel-host")
        data = os.path.join(tmp, "panel-data")
        os.makedirs(install)
        os.makedirs(data)
        for name in ("app.py", "dns_sales.py", "miniapp.py",
                     "gateways.py", "passenger_wsgi.py"):
            shutil.copy(os.path.join(HERE, name),
                        os.path.join(install, name))
        db_path = os.path.join(data, "panel.db")
        saved = {key: os.environ.get(key) for key in
                 ("RMD_DB_PATH", "RMD_CENTRAL_URL")}
        os.environ["RMD_DB_PATH"] = db_path
        os.environ["RMD_CENTRAL_URL"] = \
            "https://panel.shop-one.com"
        saved_modules = {
            name: sys.modules.get(name)
            for name in ("app", "dns_sales", "miniapp",
                         "gateways")}
        self.addCleanup(self._restore, saved, saved_modules)
        spec = importlib.util.spec_from_file_location(
            "rmd_test_real_passenger",
            os.path.join(install, "passenger_wsgi.py"))
        wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wrapper)
        wrapper._CHECK_INTERVAL_SECONDS = 0
        status, body = wsgi_call(wrapper.application)
        self.assertIn("200", status)
        self.assertEqual(json.loads(body)["version"],
                         master.PANEL_VERSION)
        # Simulate the updater sync of a new release: rename a
        # version-bumped app.py over the old one (old mtime
        # preserved) and leave the pending-health journal.
        with open(os.path.join(install, "app.py"),
                  encoding="utf-8") as fh:
            source = fh.read()
        source = source.replace(
            'PANEL_VERSION = "%s"' % master.PANEL_VERSION,
            'PANEL_VERSION = "9.9.9"', 1)
        self.assertIn('PANEL_VERSION = "9.9.9"', source)
        tmp_app = os.path.join(install, "app.py.tmp-sync")
        with open(tmp_app, "w", encoding="utf-8") as fh:
            fh.write(source)
        os.utime(tmp_app, (NOW - 86400, NOW - 86400))
        os.replace(tmp_app, os.path.join(install, "app.py"))
        journal_path = os.path.join(
            data, ".rmd-update-journal.json")
        with open(journal_path, "w", encoding="utf-8") as fh:
            json.dump({
                "state": "pending_health", "version": "9.9.9",
                "install_dir": install,
                "backup_path": "/nonexistent.zip",
                "started_at": int(time.time()),
                "deadline": int(time.time()) + 900}, fh)
        # The host never recycles the worker and nobody presses
        # Restart: the very next request must serve 9.9.9 and
        # health must be proven (journal cleared, applied
        # version recorded) -- no false success, no rollback.
        status, body = wsgi_call(wrapper.application)
        self.assertIn("200", status)
        self.assertEqual(json.loads(body)["version"], "9.9.9")
        self.assertFalse(os.path.exists(journal_path),
                         "health was not proven/confirmed")
        conn = sqlite3.connect(db_path)
        try:
            row = conn.execute(
                "SELECT value FROM settings WHERE "
                "key='panel_update_applied_version'").fetchone()
            self.assertEqual(row[0], "9.9.9")
            row = conn.execute(
                "SELECT value FROM settings WHERE "
                "key='panel_update_blacklist'").fetchone()
            self.assertNotIn("9.9.9", row[0] if row else "")
        finally:
            conn.close()

    def _restore(self, saved, saved_modules):
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        for name, module in saved_modules.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


class _Resp:
    def __init__(self, payload):
        self._data = json.dumps(payload).encode()

    def read(self, n=-1):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Round35Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0],
            central_url="https://panel.shop-one.com",
            restart_probe_interval=0.05)
        login(self.client)
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-round35-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)

    def conn(self):
        return self.panel.db()

    def journal(self, payload):
        path = master._update_journal_path(self.panel)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        self.addCleanup(
            lambda: os.path.exists(path) and os.remove(path))
        return path

    def fingerprint(self):
        conn = self.conn()
        try:
            return master._install_id_fingerprint(
                master._panel_install_id(conn))
        finally:
            conn.close()


class ProbeFallbackTest(Round35Base):
    def test_loopback_fallback_when_hairpin_blocked(self):
        fingerprint = self.fingerprint()
        seen = []

        def opener(request, timeout=None):
            seen.append((request.full_url,
                         request.headers.get("Host")))
            if "127.0.0.1" not in request.full_url:
                raise OSError("hairpin blocked")
            return _Resp({"status": "ok", "version": "9.9.9",
                          "install": fingerprint})

        conn = self.conn()
        try:
            self.assertEqual(
                master._probe_panel_version(
                    self.panel, conn=conn, opener=opener),
                "9.9.9")
        finally:
            conn.close()
        self.assertEqual(seen[-1][1], "panel.shop-one.com")

    def test_wrong_panel_answer_does_not_stop_probe(self):
        fingerprint = self.fingerprint()
        calls = []

        def opener(request, timeout=None):
            calls.append(request.full_url)
            if len(calls) == 1:
                # Another panel answers on the public domain.
                return _Resp({"status": "ok",
                              "version": "9.9.9",
                              "install": "0" * 16})
            return _Resp({"status": "ok", "version": "9.9.9",
                          "install": fingerprint})

        conn = self.conn()
        try:
            self.assertEqual(
                master._probe_panel_version(
                    self.panel, conn=conn, opener=opener),
                "9.9.9")
        finally:
            conn.close()
        self.assertGreaterEqual(len(calls), 2)

    def test_remembered_admin_host_when_central_placeholder(self):
        self.panel.cfg["central_url"] = \
            "https://panel.example.com"
        conn = self.conn()
        try:
            # Placeholder hosts are never remembered/probed.
            self.assertEqual(master._remember_probe_host(
                self.panel, conn, "panel.example.com"), "")
            self.assertEqual(
                master._panel_probe_url(self.panel, conn=conn),
                "")
            master._remember_probe_host(
                self.panel, conn, "panel.real-shop.com")
            self.assertEqual(
                master._panel_probe_url(self.panel, conn=conn),
                "https://panel.real-shop.com/healthz")
        finally:
            conn.close()


class DispatchHealthServiceTest(Round35Base):
    def test_healthz_request_confirms_pending_health(self):
        # Journal appears AFTER boot (boot confirmation already
        # ran): the first request the target version serves
        # must confirm, not wait for periodic/probe luck.
        path = self.journal({
            "state": "pending_health",
            "version": master.PANEL_VERSION,
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW + 600})
        resp = self.client.get("/healthz")
        self.assertEqual(resp["status"], 200)
        self.assertFalse(os.path.exists(path))
        conn = self.conn()
        try:
            self.assertEqual(
                master.get_setting(
                    conn, "panel_update_applied_version"),
                master.PANEL_VERSION)
        finally:
            conn.close()

    def test_old_version_request_kicks_watcher(self):
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW + 600})
        self.panel._pending_health_serviced_at = 0
        conn = self.conn()
        try:
            with mock.patch.object(
                    master, "_kick_restart_watcher") as kick:
                master._service_pending_update_health(
                    self.panel, conn)
            kick.assert_called_once()
            self.assertEqual(
                kick.call_args.kwargs["target_version"],
                "9.9.9")
        finally:
            conn.close()


class WatcherDeadlineTest(Round35Base):
    def test_watcher_enforces_deadline_rollback_itself(self):
        # No periodic run, no manual restart: at the deadline
        # the watcher rolls back + blacklists an unproven
        # update on its own (safe rollback, no false success).
        install = tempfile.mkdtemp(dir=self.tmp)
        for name in ("app.py", "passenger_wsgi.py"):
            with open(os.path.join(install, name), "w") as fh:
                fh.write("PANEL_VERSION='9.9.9'\n")
        backup = os.path.join(self.tmp, "backup.zip")
        with zipfile.ZipFile(backup, "w") as zf:
            zf.writestr("app.py", "PANEL_VERSION='1.0.0'\n")
            for name in ("dns_sales.py", "miniapp.py",
                         "gateways.py", "passenger_wsgi.py"):
                zf.writestr(name, "# stub\n")
        path = self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW + 1})
        # Probe keeps answering with the old version: unproven.
        fingerprint = self.fingerprint()

        def opener(request, timeout=None):
            return _Resp({"status": "ok", "version": "1.0.0",
                          "install": fingerprint})

        self.panel.cfg["restart_probe_opener"] = opener
        self.assertTrue(master._kick_restart_watcher(
            self.panel, install, target_version="9.9.9",
            deadline=NOW + 1))
        # Deadline passes (fake clock) while watcher runs.
        self.clock[0] = NOW + 10
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and \
                os.path.exists(path):
            time.sleep(0.05)
        self.assertFalse(os.path.exists(path),
                         "watcher never enforced the deadline")
        conn = self.conn()
        try:
            self.assertIn("9.9.9",
                          master._blacklisted_versions(conn))
        finally:
            conn.close()
        with open(os.path.join(install, "app.py")) as fh:
            self.assertIn("1.0.0", fh.read())


class BackgroundApplyTest(Round35Base):
    def test_apply_post_answers_at_once_and_result_shown(self):
        started = threading.Event()
        release = threading.Event()

        def slow_apply(app, conn, probe_host=""):
            started.set()
            release.wait(10)
            return False, "apply-boom-35"

        with mock.patch.object(master, "apply_panel_update",
                               slow_apply):
            begin = time.monotonic()
            resp = self.client.post_form(
                "/admin/update", {"action": "apply"})
            elapsed = time.monotonic() - begin
            self.assertEqual(resp["status"], 200)
            # The POST must not wait for the update itself
            # (that wait was the LiteSpeed 503).
            self.assertLess(elapsed, 5)
            self.assertTrue(started.wait(5))
            # Second click while running: honest busy, no
            # second apply.
            resp2 = self.client.post_form(
                "/admin/update", {"action": "apply"})
            self.assertEqual(resp2["status"], 200)
            release.set()
            body = ""
            for _ in range(100):
                body = self.client.get("/admin/update")["body"]
                if "apply-boom-35" in body:
                    break
                time.sleep(0.05)
        self.assertIn("apply-boom-35", body)
        self.assertIn('class="alert err"', body)



class GatewayWriteApiTest(Round35Base):
    """Round 35 parity: gateway/logical-node writes in the
    public API under nodes:write; code-push actions refused."""

    def master_key(self):
        body = self.client.get(
            "/admin/settings?tab=advanced")["body"]
        match = re.search(r"rmd_api_[A-Za-z0-9_-]+", body)
        self.assertIsNotNone(match)
        return match.group(0)

    def auth(self, key):
        return {"Authorization": "Bearer " + key}

    def make_key(self, scopes):
        resp = self.client.post_json(
            "/api/v1/api-keys",
            {"name": "bot", "scopes": scopes},
            headers=self.auth(self.master_key()))
        self.assertEqual(resp["status"], 201, resp["body"])
        return json.loads(resp["body"])["data"]["api_key"]

    def test_gateway_and_node_write_scope_and_actions(self):
        ro = self.make_key(["read"])
        resp = self.client.post_json(
            "/api/v1/gateways", {"name": "nope"},
            headers=self.auth(ro))
        self.assertEqual(resp["status"], 403, resp["body"])

        nw = self.make_key(["read", "nodes:write"])
        resp = self.client.post_json(
            "/api/v1/gateways",
            {"name": "tr-1", "server_ip": "203.0.113.50"},
            headers=self.auth(nw))
        self.assertEqual(resp["status"], 201, resp["body"])
        data = json.loads(resp["body"])["data"]
        gw_id = data["gateway"]["id"]
        self.assertTrue(data["join_code"])
        self.assertGreater(data["join_code_expires_at"], NOW)

        resp = self.client.request(
            "PATCH", "/api/v1/gateways/" + gw_id,
            json_body={"domain": "dns.example.com"},
            headers=self.auth(nw))
        self.assertEqual(resp["status"], 200, resp["body"])
        gw = json.loads(resp["body"])["data"]["gateway"]
        self.assertEqual(gw["name"], "tr-1")
        self.assertEqual(gw["domain"], "dns.example.com")

        resp = self.client.request(
            "PATCH", "/api/v1/gateways/" + gw_id,
            json_body={"server_ip": "192.168.1.1"},
            headers=self.auth(nw))
        self.assertNotEqual(resp["status"], 200, resp["body"])

        for action in ("update-directive", "update-latest",
                       "reinstall", "benchmark"):
            resp = self.client.post_json(
                "/api/v1/gateways/%s/action" % gw_id,
                {"action": action}, headers=self.auth(nw))
            self.assertEqual(resp["status"], 403,
                             (action, resp["body"]))

        resp = self.client.post_json(
            "/api/v1/gateways/%s/action" % gw_id,
            {"action": "join-code"}, headers=self.auth(nw))
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertTrue(
            json.loads(resp["body"])["data"]["join_code"])

        resp = self.client.post_json(
            "/api/v1/nodes",
            {"gateway_id": gw_id, "name": "eu-1",
             "tenant_id": "eu1"},
            headers=self.auth(nw))
        self.assertEqual(resp["status"], 201, resp["body"])
        node_id = json.loads(resp["body"])["data"]["node"]["id"]

        resp = self.client.post_json(
            "/api/v1/nodes/%s/action" % node_id,
            {"action": "disable"}, headers=self.auth(nw))
        self.assertEqual(resp["status"], 200, resp["body"])
        self.assertFalse(
            json.loads(resp["body"])["data"]["node"]["enabled"])

        resp = self.client.request(
            "DELETE", "/api/v1/nodes/" + node_id,
            headers=self.auth(nw))
        self.assertEqual(resp["status"], 200, resp["body"])

        resp = self.client.request(
            "DELETE", "/api/v1/gateways/" + gw_id,
            headers=self.auth(nw))
        self.assertEqual(resp["status"], 200, resp["body"])
        conn = self.conn()
        try:
            self.assertIsNone(conn.execute(
                "SELECT id FROM gateways WHERE id=?",
                (gw_id,)).fetchone())
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
