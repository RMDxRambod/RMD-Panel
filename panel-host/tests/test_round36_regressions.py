# -*- coding: utf-8 -*-
"""Round 36: live 1.0.90 failures.

1. Panel update wedged behind the old lock ("another
   update/rollback is already running") and needed a manual
   cPanel Restart. flock alone cannot tell a live holder from a
   wedged one, and the first hop is executed by the OLD code
   (no owner metadata). Fix: the flock is a progress lease --
   the holder touches an owner sidecar at every phase/file
   boundary; a contender may take over only when the lease is
   provably stale (new-code holder: no progress past the stale
   window; legacy holder: journal evidence or long continuous
   busy), the wedged holder is fenced at its next mutation
   boundary, and recovery still rolls back from the journal
   backup. A fresh lease / fresh syncing journal is never
   preempted.

2. DNS connection-test popup never showed: the result popup
   lives inside the DNS tab panel, but the POST reload always
   re-checked the status tab, so display:none hid the fixed
   popup with its ancestor. The buyer tested twice, the page
   went to /dns-test and back, and no result appeared. Fix:
   land on the DNS tab when a test result is present.

3. External-probe classification (host-panel parity with the
   Go panel): a node leg failing at transport level
   (refused/timeout/reset) while the same-port control fully
   succeeds is a definite network-class not-ready -- it used
   to read inconclusive, so ready rested on the node's
   internal probe, which hairpins past the provider firewall
   ("DoH ready" over a customer-refused 8443). Hysteresis
   absorbs the first two failures against a previously
   positive verdict; the third drops it. Inconclusive remains
   only when this panel cannot verify: the control also
   fails, split-horizon with no fallback, a local egress
   block, or a custom port.

Run from panel-host/:
  python3 -m unittest tests.test_round36_regressions -v
"""

import fcntl
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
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
CORE = master._UPDATE_CORE_MODULES
CLIENT_IP = "198.51.100.7"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class Round36Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-round36-")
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

    def install_tree(self, app_text="# old app\n"):
        install = tempfile.mkdtemp(dir=self.tmp)
        for name in CORE:
            write(os.path.join(install, name),
                  app_text if name == "app.py" else "# old\n")
        return install

    def backup_zip(self, app_text="# backup app\n"):
        backup = os.path.join(self.tmp, "backup.zip")
        with zipfile.ZipFile(backup, "w") as zf:
            zf.writestr("app.py", app_text)
            for name in CORE[1:]:
                zf.writestr(name, "# backup\n")
        return backup

    def legacy_hold(self):
        """Flock the lock file the way OLD code did: no owner
        sidecar, no progress, just the flock."""
        path = os.path.join(
            os.path.dirname(
                os.path.abspath(self.panel.cfg["db_path"])),
            ".rmd-update.lock")
        fh = open(path, "a+")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(fh.close)
        # Any sidecar from a previous new-code holder in this
        # test must not leak into the legacy simulation.
        for suffix in (".owner.json", ".seen.json"):
            try:
                os.remove(path + suffix)
            except OSError:
                pass
        return fh

    def fake_release(self, version="9.9.9"):
        app_text = ("# new app\nPANEL_VERSION = %r\n"
                    "def migrate_db(conn):\n    pass\n" % version)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("panel-host/app.py", app_text)
            for name in CORE[1:]:
                zf.writestr("panel-host/" + name, "# new\n")
        payload = buf.getvalue()
        sha = hashlib.sha256(payload).hexdigest()
        release = {"tag_name": "v" + version, "assets": [
            {"name": "panel-version.json",
             "browser_download_url":
             "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/panel-version.json"},
            {"name": "RMD-PANEL-Host-cPanel.zip",
             "browser_download_url": "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/RMD-PANEL-Host-cPanel.zip"},
            {"name": "SHA256SUMS.txt",
             "browser_download_url":
             "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/SHA256SUMS.txt"}]}

        class Resp:
            def __init__(self, data):
                self.data = data
                self.pos = 0

            def read(self, n=-1):
                if n is None or n < 0:
                    chunk = self.data[self.pos:]
                    self.pos = len(self.data)
                    return chunk
                chunk = self.data[self.pos:self.pos + n]
                self.pos += len(chunk)
                return chunk

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def opener(url):
            if "releases/latest" in url:
                return Resp(json.dumps(release).encode())
            if url.endswith("panel-version.json"):
                return Resp(json.dumps(
                    {"version": version}).encode())
            if url.endswith("SHA256SUMS.txt"):
                return Resp(("%s  RMD-PANEL-Host-cPanel.zip\n"
                             % sha).encode())
            return Resp(payload)

        return opener


class UpdateLockLeaseTest(Round36Base):
    def test_fresh_lease_blocks_contender(self):
        with master._update_lock(self.panel) as holder:
            self.assertTrue(holder.owned())
            with self.assertRaises(master._UpdateBusy):
                with master._update_lock(self.panel):
                    pass
            conn = self.conn()
            try:
                # Round 47: resolve+download runs outside the
                # lock; a fresh lease still blocks the apply
                # phase itself when an update is available.
                with mock.patch.object(
                        master, "panel_update_status",
                        return_value={
                            "version": "9.9.9",
                            "available": True,
                            "sha256": "a" * 64,
                            "zip_url": ""}), \
                        mock.patch.object(
                            master,
                            "_download_update_zip_cached",
                            return_value=b"PK"):
                    ok, msg = master.apply_panel_update(
                        self.panel, conn)
                self.assertFalse(ok)
                self.assertIn("در حال انجام", msg)
            finally:
                conn.close()

    def test_stale_progress_takeover_and_fencing(self):
        holder = master._update_lock(self.panel)
        holder.__enter__()
        try:
            # Simulate a wedged holder: progress stopped long
            # past the stale window (trickling download / hung
            # verify / stuck fsync all look like this).
            owner = json.loads(read(holder.owner_path))
            owner["progress_at"] = int(time.time()) - 100000
            write(holder.owner_path, json.dumps(owner))
            contender = master._update_lock(self.panel)
            contender.__enter__()
            try:
                self.assertTrue(contender.took_over)
                self.assertTrue(contender.owned())
                self.assertFalse(holder.owned())
                # The wedged holder waking up must not delete
                # or clobber the new owner's lock/sidecar.
                holder.__exit__()
                self.assertTrue(contender.owned())
                owner = json.loads(read(contender.owner_path))
                self.assertEqual(owner["token"],
                                 contender.token)
            finally:
                contender.__exit__()
            # After the contender, the fenced holder's mutation
            # boundary raises instead of syncing under it.
            holder2 = master._update_lock(self.panel)
            holder2.__enter__()
            try:
                owner = json.loads(read(holder2.owner_path))
                owner["progress_at"] = int(time.time()) - 100000
                write(holder2.owner_path, json.dumps(owner))
                with master._update_lock(self.panel):
                    pass
                token = master._UPDATE_LOCK_FENCE.set(holder2)
                try:
                    with self.assertRaises(
                            master._UpdateFenced):
                        master._assert_update_fence()
                    install = self.install_tree()
                    staging = self.install_tree("# staged\n")
                    with self.assertRaises(
                            master._UpdateFenced):
                        master._sync_staged_panel(
                            staging, install)
                    self.assertEqual(
                        read(os.path.join(install, "app.py")),
                        "# old app\n")
                finally:
                    master._UPDATE_LOCK_FENCE.reset(token)
            finally:
                holder2.__exit__()
        finally:
            holder.__exit__()

    def test_legacy_pending_health_proven_takeover_confirms(self):
        # First hop: old code synced the new version, then
        # wedged holding the flock (no sidecar). This code is
        # serving the target, so health is proven; recovery
        # must confirm instead of deferring forever.
        self.legacy_hold()
        path = self.journal({
            "state": "pending_health",
            "version": master.PANEL_VERSION,
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE,
            "started_at": NOW - 100000,
            "deadline": NOW - 1})
        conn = self.conn()
        try:
            error = master._recover_update_journal(
                self.panel, HERE, conn=conn, startup=True)
            self.assertEqual(error, "")
            self.assertFalse(os.path.exists(path))
            self.assertEqual(
                master.get_setting(
                    conn, "panel_update_applied_version"),
                master.PANEL_VERSION)
        finally:
            conn.close()

    def test_legacy_fresh_syncing_journal_never_preempted(self):
        # Rollback safety: a legacy holder mid-sync (fresh
        # journal) is live -- no takeover, no rollback under it.
        self.legacy_hold()
        install = self.install_tree("# half-synced\n")
        backup = self.backup_zip()
        path = self.journal({
            "state": "syncing", "backup_path": backup,
            "install_dir": install, "started_at": NOW})
        conn = self.conn()
        try:
            error = master._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertIn("در حال انجام", error)
            self.assertTrue(os.path.exists(path))
            self.assertEqual(
                read(os.path.join(install, "app.py")),
                "# half-synced\n")
            with self.assertRaises(master._UpdateBusy):
                with master._update_lock(self.panel):
                    pass
        finally:
            conn.close()

    def test_legacy_old_syncing_journal_recovers_rollback(self):
        # Holder died/wedged mid-sync long ago: takeover, then
        # recovery rolls back from the journal backup (safe
        # rollback preserved, not skipped).
        self.legacy_hold()
        install = self.install_tree("# half-synced\n")
        backup = self.backup_zip("# backup app\n")
        path = self.journal({
            "state": "syncing", "backup_path": backup,
            "install_dir": install,
            "started_at": NOW - 100000})
        conn = self.conn()
        try:
            error = master._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertEqual(error, "")
            self.assertFalse(os.path.exists(path))
            self.assertEqual(
                read(os.path.join(install, "app.py")),
                "# backup app\n")
        finally:
            conn.close()

    def test_legacy_no_journal_needs_continuous_busy_evidence(self):
        self.legacy_hold()
        # First sighting: never preempt a live legacy apply.
        with self.assertRaises(master._UpdateBusy):
            with master._update_lock(self.panel):
                pass
        # Continuous busy past the legacy window: takeover.
        probe = master._update_lock(self.panel)
        seen = json.loads(read(probe.seen_path))
        seen["first_seen"] = int(time.time()) - 100000
        write(probe.seen_path, json.dumps(seen))
        with master._update_lock(self.panel) as lock:
            self.assertTrue(lock.took_over)
            self.assertTrue(lock.owned())

    def test_fenced_apply_no_blacklist_no_restore(self):
        install = self.install_tree()
        opener = self.fake_release()
        conn = self.conn()
        try:
            with mock.patch.object(
                    master, "_sync_staged_panel",
                    side_effect=master._UpdateFenced()), \
                    mock.patch.object(
                        master, "_restore_backup_zip") as restore:
                ok, msg = master.apply_panel_update(
                    self.panel, conn, opener=opener,
                    install_dir=install)
            self.assertFalse(ok)
            self.assertIn("قفل آپدیت", msg)
            restore.assert_not_called()
            self.assertNotIn(
                "9.9.9", master._blacklisted_versions(conn))
            self.assertEqual(
                read(os.path.join(install, "app.py")),
                "# old app\n")
        finally:
            conn.close()

    def test_fenced_rollback_no_snapshot_restore(self):
        install = self.install_tree()
        master._create_update_backup(self.panel, install)
        calls = []

        def fenced(app, backup_path, install_dir):
            calls.append(1)
            raise master._UpdateFenced()

        conn = self.conn()
        try:
            with mock.patch.object(
                    master, "_restore_backup_zip", fenced):
                ok, msg = master.rollback_panel_update(
                    self.panel, conn, install_dir=install)
            self.assertFalse(ok)
            self.assertIn("قفل آپدیت", msg)
            self.assertEqual(len(calls), 1)
        finally:
            conn.close()

    def test_prune_keeps_newer_valid_backup(self):
        install = self.install_tree()
        old = master._create_update_backup(self.panel, install)
        newer = master._create_update_backup(self.panel, install)
        os.utime(old, (NOW, NOW))
        os.utime(newer, (NOW + 100, NOW + 100))
        master._prune_update_backups(self.panel, keep_path=old)
        # A later operation's valid backup is not the older
        # holder's to delete.
        self.assertTrue(os.path.exists(old))
        self.assertTrue(os.path.exists(newer))

    def test_wedged_kick_flag_allows_takeover_run(self):
        # Background run wedged + lock lease stale: a fresh
        # click starts a takeover run instead of busy forever.
        holder = master._update_lock(self.panel)
        holder.__enter__()
        try:
            owner = json.loads(read(holder.owner_path))
            owner["progress_at"] = int(time.time()) - 100000
            write(holder.owner_path, json.dumps(owner))
            self.panel._panel_update_kick_lock = \
                master.threading.Lock()
            self.panel._panel_update_running = True
            self.panel._panel_update_run_token = "wedged"
            self.panel._panel_update_started_at = \
                time.monotonic() - 100000
            with mock.patch.object(
                    master, "apply_panel_update",
                    return_value=(True, "takeover-ok")):
                started, _msg = master._kick_panel_update(
                    self.panel)
                self.assertTrue(started)
                body = ""
                for _ in range(100):
                    conn = self.conn()
                    try:
                        body = master.get_setting(
                            conn, "panel_update_last_result")
                    finally:
                        conn.close()
                    if "takeover-ok" in body:
                        break
                    time.sleep(0.05)
            self.assertIn("takeover-ok", body)
        finally:
            holder.__exit__()

    def test_verify_timeout_kills_grandchild(self):
        # Staged migrate spawns a grandchild holding stdout and
        # hangs: verify must time out promptly and kill the
        # whole process group, not wedge the lock holder.
        staging = self.install_tree()
        pid_file = os.path.join(self.tmp, "grandchild.pid")
        write(os.path.join(staging, "app.py"),
              "PANEL_VERSION = '9.9.9'\n"
              "import subprocess, sys, time\n"
              "def migrate_db(conn):\n"
              "    proc = subprocess.Popen(\n"
              "        [sys.executable, '-c',\n"
              "         'import time; time.sleep(60)'])\n"
              "    open(%r, 'w').write(str(proc.pid))\n"
              "    time.sleep(60)\n" % pid_file)
        self.panel.cfg["update_verify_timeout_seconds"] = 1
        conn = self.conn()
        try:
            begin = time.monotonic()
            with self.assertRaises(Exception):
                master._verify_staged_panel(
                    self.panel, conn, staging, "9.9.9")
            self.assertLess(time.monotonic() - begin, 20)
        finally:
            conn.close()
        if os.path.exists(pid_file):
            pid = int(read(pid_file))
            for _ in range(50):
                try:
                    os.kill(pid, 0)
                except OSError:
                    break
                time.sleep(0.1)
            with self.assertRaises(OSError):
                os.kill(pid, 0)


    def test_legacy_fresh_pending_health_not_preempted(self):
        # Live legacy holder in post-sync bookkeeping, journal
        # fresh and within deadline: defer, never steal.
        self.legacy_hold()
        path = self.journal({
            "state": "pending_health",
            "version": master.PANEL_VERSION,
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE,
            "started_at": NOW, "deadline": NOW + 600})
        conn = self.conn()
        try:
            error = master._recover_update_journal(
                self.panel, HERE, conn=conn, startup=True)
            self.assertIn("در حال انجام", error)
            self.assertTrue(os.path.exists(path))
        finally:
            conn.close()

    def test_excl_fallback_stale_takeover(self):
        # No flock: a killed holder used to leave .excl behind
        # forever. The lease takeover must free it, and the
        # fenced holder must not delete the new owner's file.
        with mock.patch.dict(sys.modules, {"fcntl": None}):
            holder = master._update_lock(self.panel)
            holder.__enter__()
            try:
                with self.assertRaises(master._UpdateBusy):
                    with master._update_lock(self.panel):
                        pass
                owner = json.loads(read(holder.owner_path))
                owner["progress_at"] = int(time.time()) - 100000
                write(holder.owner_path, json.dumps(owner))
                contender = master._update_lock(self.panel)
                contender.__enter__()
                try:
                    self.assertTrue(contender.took_over)
                    holder.__exit__()
                    self.assertTrue(contender.owned())
                    self.assertTrue(os.path.exists(
                        contender.path + ".excl"))
                finally:
                    contender.__exit__()
                self.assertFalse(os.path.exists(
                    contender.path + ".excl"))
            finally:
                holder.__exit__()

    def test_takeover_mutex_wedge_reports_busy(self):
        probe = master._update_lock(self.panel)
        fh = open(probe.path + ".mutex", "a+")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.addCleanup(fh.close)
        self.panel.cfg["update_lock_mutex_seconds"] = 0.2
        begin = time.monotonic()
        with self.assertRaises(master._UpdateBusy):
            with master._update_lock(self.panel):
                pass
        self.assertLess(time.monotonic() - begin, 5)


class DnsTestPopupTabsTest(Round36Base):
    def setUp(self):
        super().setUp()
        self.client.cookies["wpd_lang"] = "fa"
        conn = self.conn()
        try:
            conn.execute(
                "INSERT INTO gateways(id,name,enabled,"
                "approval_status,server_ip,last_heartbeat_at,"
                "last_health_status,created_at,updated_at) "
                "VALUES('gw1','gw1',1,'approved','203.0.113.5',"
                "?, 'serving',?,?)", (NOW, NOW, NOW))
            conn.execute(
                "INSERT INTO nodes(id,gateway_id,tenant_id,name,"
                "created_at,updated_at) VALUES('node1','gw1',"
                "'tenant1','node1',?,?)", (NOW, NOW))
            conn.execute(
                "INSERT INTO node_users(id,node_id,username,plan,"
                "registered_ip,reseller_id,sub_token_hash,"
                "reg_password_hash,created_at,updated_at) VALUES"
                "('u1','node1','buyer1','gaming',?,'',?,?,?,?)",
                (CLIENT_IP,
                 master.node_secret_hash("sub-token-1"),
                 master.node_secret_hash("reg-pass"), NOW, NOW))
            master.set_setting(
                conn, "active_sub_theme_id",
                "builtin:dashboard-tabs")
            conn.commit()
        finally:
            conn.close()

    def test_dns_test_result_lands_on_dns_tab_with_popup(self):
        # Plain page load: status tab first, no popup.
        body = self.client.get("/sub/sub-token-1")["body"]
        self.assertIn('id="tab-status" checked', body)
        self.assertIn('id="tab-dns">', body)
        self.assertNotIn('id="dns-test-result"', body)
        # Test twice (the live report): each POST reload must
        # land on the DNS tab so the popup ancestor is displayed
        # and the result is actually visible.
        for _ in range(2):
            resp = self.client.post_form(
                "/sub/sub-token-1/dns-test", {}, csrf=False)
            self.assertEqual(resp["status"], 200,
                             resp["body"][:200])
            body = resp["body"]
            self.assertIn('id="tab-dns" checked', body)
            self.assertIn('id="tab-status">', body)
            self.assertEqual(
                body.count('id="dns-test-result"'), 1)
            self.assertIn("کوئری", body)
            # Inline copy remains after dismissing the popup.
            self.assertIn('role="status"', body)
        # Non-tab families keep the popup in the visible flow.
        conn = self.conn()
        try:
            master.set_setting(
                conn, "active_sub_theme_id",
                "builtin:liquid-glass-dark")
            conn.commit()
        finally:
            conn.close()
        resp = self.client.post_form(
            "/sub/sub-token-1/dns-test", {}, csrf=False)
        self.assertEqual(resp["status"], 200)
        self.assertIn('id="dns-test-result"', resp["body"])
        self.assertNotIn('id="tab-dns"', resp["body"])
        conn = self.conn()
        try:
            master.set_setting(
                conn, "active_sub_theme_id",
                "builtin:sidebar-pro")
            conn.commit()
        finally:
            conn.close()
        resp = self.client.post_form(
            "/sub/sub-token-1/dns-test", {}, csrf=False)
        self.assertEqual(resp["status"], 200)
        self.assertIn('id="dns-test-result"', resp["body"])


class ExternalProbeClassificationTest(Round36Base):
    """Round 36 item 3 (see module docstring)."""

    def _harness(self, failures=None, resolve=None):
        from test_round34_external_probe_regressions import (
            ProbeHarness)
        return ProbeHarness(failures=failures, resolve=resolve)

    def test_refused_timeout_reset_healthy_control_definite(self):
        from test_round34_external_probe_regressions import (
            HOSTNAME, NODE_IP)
        for exc in (ConnectionRefusedError(111, "refused"),
                    TimeoutError("timed out"),
                    ConnectionResetError(104, "reset by peer")):
            out = self._harness(failures={
                (NODE_IP, 853): exc,
                (NODE_IP, 8443): exc}).run(fallback_ip=NODE_IP)
            self.assertFalse(out["dot_ok"], out)
            self.assertFalse(out["doh_ok"], out)
            # Round 48: refused is definite (healthy control /
            # custom 8443); silent timeout/reset enter the
            # rescue and stay not-ready inconclusive here.
            refused_case = isinstance(
                exc, ConnectionRefusedError)
            self.assertEqual(out["dot_inconclusive"],
                             not refused_case, out)
            self.assertEqual(out["doh_inconclusive"],
                             not refused_case, out)
            # Network-class: hysteresis absorbs a transient.
            self.assertTrue(out["dot_network"], out)
            self.assertTrue(out["doh_network"], out)
            if refused_case:
                self.assertIn("does not rescue",
                              out["doh_error"])
            else:
                self.assertIn("inconclusive", out["doh_error"])
            for label, port, error in (
                    ("DoT", 853, out["dot_error"]),):
                self.assertIn(
                    "control %s probe on TCP %d succeeded"
                    % (label, port), error)
                self.assertIn("panel-to-node", error)
                self.assertIn("not proven ready for customers",
                              error)
                self.assertIn("node/provider firewall", error)
                self.assertIn("Next steps:", error)
                self.assertIn("outside this host", error)
                self.assertIn(
                    "check the node listener", error)
                self.assertIn(
                    "this panel host's egress IP", error)
                if refused_case:
                    self.assertIn("does not rescue", error)
                else:
                    self.assertIn("inconclusive", error)
                    self.assertIn(
                        "قابل راستی‌آزمایی نیست", error)
                self.assertNotIn("; ", error)
            self.assertIn(HOSTNAME, out["doh_error"])

    def test_inconclusive_only_when_panel_cannot_verify(self):
        from test_round34_external_probe_regressions import (
            CONTROL_DOH_IP, CONTROL_DOT_IP, NODE_IP,
            _split_resolve)
        refused = ConnectionRefusedError(111, "refused")
        # Control also fails: panel egress cannot be proven.
        out = self._harness(failures={
            (NODE_IP, 853): refused, (NODE_IP, 8443): refused,
            (CONTROL_DOT_IP, 853): refused,
            (CONTROL_DOH_IP, 8443): refused}).run(
                fallback_ip=NODE_IP)
        # DoT refused + failed control: inconclusive, not
        # rescued. DoH 8443 refused: definite (round 48).
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["doh_ok"], out)
        # Split-horizon with no fallback: never dialled.
        harness = self._harness(resolve=_split_resolve)
        out = harness.run()
        self.assertEqual(harness.calls, [])
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        # Local egress block on this panel host.
        import errno
        blocked = PermissionError(
            errno.EPERM, "operation not permitted")
        out = self._harness(failures={
            (NODE_IP, 853): blocked,
            (NODE_IP, 8443): blocked}).run(
                fallback_ip=NODE_IP)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertIn("local egress block", out["doh_error"])
        # Custom ports: no same-port control exists; a silent
        # failure is inconclusive, a definite refused is
        # definite not-ready (round 48).
        timeout = TimeoutError("timed out")
        out = self._harness(failures={
            (NODE_IP, 8853): timeout,
            (NODE_IP, 9443): timeout}).run(
                doh_port=9443, dot_port=8853,
                fallback_ip=NODE_IP)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertIn("no valid same-port control", out["doh_error"])
        out = self._harness(failures={
            (NODE_IP, 8853): refused,
            (NODE_IP, 9443): refused}).run(
                doh_port=9443, dot_port=8853,
                fallback_ip=NODE_IP)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertFalse(out["doh_inconclusive"], out)
        self.assertIn("does not rescue", out["doh_error"])

    def _seed_gateway(self, conn, **overrides):
        from test_private_dns_1069 import CERT_OK, HOSTNAME
        values = {
            "external_dot_probe_ok": 1,
            "external_doh_probe_ok": 1,
            "external_dot_inconclusive": 0,
            "external_doh_inconclusive": 0,
            "external_dot_fail_streak": 0,
            "external_doh_fail_streak": 0,
        }
        values.update(overrides)
        conn.execute(
            "INSERT INTO gateways(id,name,server_ip,"
            "owner_reseller_id,acme_domain,acme_status,"
            "cert_not_after,doh_enabled,dot_enabled,"
            "doh_running,dot_running,transports_hostname,"
            "doh_port,dot_port,external_dot_probe_ok,"
            "external_doh_probe_ok,"
            "external_dot_inconclusive,"
            "external_doh_inconclusive,"
            "external_dot_fail_streak,"
            "external_doh_fail_streak,"
            "external_probe_checked_at,enabled,"
            "approval_status,created_at,updated_at) "
            "VALUES('gw1','gw1','203.0.113.5','',?,"
            "'issued:' || ?,?,1,1,1,1,?,8443,853,?,?,?,?,?,?,"
            "?,1,'approved',?,?)",
            (HOSTNAME, HOSTNAME, CERT_OK, HOSTNAME,
             values["external_dot_probe_ok"],
             values["external_doh_probe_ok"],
             values["external_dot_inconclusive"],
             values["external_doh_inconclusive"],
             values["external_dot_fail_streak"],
             values["external_doh_fail_streak"],
             NOW - 100, NOW, NOW))
        conn.commit()
        return {
            "host": HOSTNAME, "doh_port": 8443, "dot_port": 853,
            "doh_enabled": 1, "dot_enabled": 1,
            "cert_not_after": CERT_OK, "enabled": 1,
            "approval_status": "approved",
            "acme_domain": HOSTNAME, "override_url": "",
            "transports_due": True, "fallback_ip": ""}

    def _definite_network_result(self):
        return {
            "dot_ok": False, "doh_ok": False,
            "dot_error": ("external DoT panel-to-node path "
                          "did not answer, so this transport "
                          "is not ready for customers. "
                          "Next steps: dot"),
            "doh_error": ("external DoH panel-to-node path "
                          "did not answer, so this transport "
                          "is not ready for customers. "
                          "Next steps: doh"),
            "dot_inconclusive": False,
            "doh_inconclusive": False,
            "dot_network": True, "doh_network": True,
            "dot_skipped": False, "doh_skipped": False,
            "override_skipped": True}

    def test_hysteresis_absorbs_two_then_drops(self):
        # Previously positive (ok, and separately a stored
        # pre-round-36 inconclusive): the first two definite
        # network failures keep the verdict, the third drops
        # it to a plain not-ready.
        for seed in (
                {"external_dot_probe_ok": 1,
                 "external_doh_probe_ok": 1},
                {"external_dot_probe_ok": 0,
                 "external_doh_probe_ok": 0,
                 "external_dot_inconclusive": 1,
                 "external_doh_inconclusive": 1}):
            conn = self.conn()
            try:
                conn.execute("DELETE FROM gateways")
                snapshot = self._seed_gateway(conn, **seed)
                result = self._definite_network_result()
                for streak in (1, 2):
                    master._write_external_probe_verdict(
                        conn, "gw1", snapshot, result, NOW)
                    conn.commit()
                    row = dict(conn.execute(
                        "SELECT * FROM gateways WHERE id='gw1'"
                    ).fetchone())
                    self.assertEqual(
                        row["external_dot_probe_ok"],
                        seed["external_dot_probe_ok"], row)
                    self.assertEqual(
                        row["external_dot_inconclusive"],
                        seed.get(
                            "external_dot_inconclusive", 0),
                        row)
                    self.assertEqual(
                        row["external_dot_fail_streak"],
                        streak, row)
                    self.assertEqual(
                        row["external_doh_fail_streak"],
                        streak, row)
                master._write_external_probe_verdict(
                    conn, "gw1", snapshot, result, NOW)
                conn.commit()
                row = dict(conn.execute(
                    "SELECT * FROM gateways WHERE id='gw1'"
                ).fetchone())
                self.assertEqual(
                    row["external_dot_probe_ok"], 0, row)
                self.assertEqual(
                    row["external_doh_probe_ok"], 0, row)
                self.assertEqual(
                    row["external_dot_inconclusive"], 0, row)
                self.assertEqual(
                    row["external_doh_inconclusive"], 0, row)
                self.assertIn("not ready for customers",
                              row["external_probe_error"], row)
            finally:
                conn.close()

    def test_guide_definite_path_failure_not_ready(self):
        from test_private_dns_1069 import HOSTNAME, ready_gateway
        result = self._definite_network_result()
        error = "; ".join((result["dot_error"],
                           result["doh_error"]))
        gateway = ready_gateway(
            external_dot_probe_ok=0, external_doh_probe_ok=0,
            external_dot_inconclusive=0,
            external_doh_inconclusive=0,
            external_probe_error=error)
        # Fresh internal probe ok is not enough any more.
        guide = master.gateway_guide(
            gateway, now=NOW, lang="en")
        self.assertFalse(guide["dot_ready"], guide)
        self.assertFalse(guide["doh_ready"], guide)
        # Round 37: verified fields stay empty; configured
        # hostname/URL ride unverified fields, ready False.
        self.assertEqual(guide["private_dns_hostname"], "")
        self.assertEqual(guide["doh_url"], "")
        self.assertEqual(
            guide["private_dns_hostname_configured"], HOSTNAME)
        self.assertIn(HOSTNAME, guide["doh_url_configured"])
        self.assertTrue(guide["private_dns_hostname_unverified"])
        self.assertTrue(guide["doh_url_unverified"])
        self.assertFalse(guide["dot_inconclusive"], guide)
        self.assertFalse(guide["doh_inconclusive"], guide)
        # Buyer status stays generic: no raw diagnosis.
        for status in (guide["private_dns_status"],
                       guide["doh_status"]):
            self.assertNotIn("panel-to-node", status)
            self.assertNotIn("203.0.113.5", status)
        # Admin sees the definite diagnosis + next steps,
        # never the inconclusive wording.
        admin = master.gateway_guide(
            gateway, now=NOW, lang="en", admin_detail=True)
        for status in (admin["private_dns_status"],
                       admin["doh_status"]):
            self.assertIn("is not ready:", status)
            self.assertIn("not ready for customers", status)
            self.assertIn("Next steps:", status)
            self.assertNotIn("not externally verified", status)
            self.assertNotIn("inconclusive", status)
        self.assertIn("Next steps: dot",
                      admin["private_dns_status"])
        self.assertIn("Next steps: doh", admin["doh_status"])
        self.assertIn("not verified from here",
                      guide["private_dns_status"])


if __name__ == "__main__":
    unittest.main()
