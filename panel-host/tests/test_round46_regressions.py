# -*- coding: utf-8 -*-
"""Round 46 host regressions.

Live: Turkey node healthy, check-host reached TCP 853/8443
from five countries, public record correct -- yet the host
panel never gave ready. The public-record rescue starved on
its own mechanics (shared 10s deadline, per-question
re-resolve, sequential A/AAAA, IPv6-first candidates with
4s connects on a SYN-drop host, 4 resolve slots for five
providers, a wrong OpenDNS pin, random DoH query IDs some
providers answer with zero), and a panel-to-node failure
with a healthy control stayed definite on this panel's
vantage point alone. Plus: empty heartbeat hostname,
stale pending-health journal/banner, trickling update
download holding the lock, and auto-update check/busy
failures eating the 6-hour quota.

Run from panel-host/:
  python3 -m unittest tests.test_round46_regressions -v
"""
import base64
import errno
import json
import os
import sqlite3
import sys
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as panel  # noqa: E402
from test_panel_host import make_client  # noqa: E402
from test_private_dns_1069 import CERT_OK, NOW  # noqa: E402
from test_round42_regressions import (  # noqa: E402
    HOSTNAME, NODE_IP, WRONG_IP, ProbeHarness)
from test_round43_regressions import egress_failures  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROVIDERS = ("cloudflare-dns.com", "dns.google",
             "dns.quad9.net", "unfiltered.adguard-dns.com",
             "doh.opendns.com")
PINNED = ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
          "9.9.9.9", "149.112.112.112", "94.140.14.140",
          "94.140.14.141", "146.112.41.2")


class RescueMechanicsTest(unittest.TestCase):
    def test_resolve_slots_at_least_twelve(self):
        slots = panel._EXTERNAL_PROBE_RESOLVE_SLOTS
        acquired = 0
        try:
            while slots.acquire(blocking=False):
                acquired += 1
            self.assertGreaterEqual(acquired, 12)
        finally:
            for _ in range(acquired):
                slots.release()

    def test_resolve_once_per_provider_cached(self):
        harness = ProbeHarness(failures=egress_failures())
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        for provider in PROVIDERS:
            # dns.google is also the DoT control leg.
            want = 2 if provider == "dns.google" else 1
            self.assertEqual(
                harness.resolve_calls.count(provider), want,
                harness.resolve_calls)

    def test_ipv4_first_and_connect_timeout_capped(self):
        failures = egress_failures()
        refused = ConnectionRefusedError(errno.ECONNREFUSED,
                                         "refused")
        for ip in PINNED:
            failures[(ip, 443)] = refused
        harness = ProbeHarness(
            failures=failures,
            provider_resolve={
                "cloudflare-dns.com": (
                    "2606:4700:4700::1111", "162.159.36.1"),
                "dns.google": ("142.250.72.14",),
                "dns.quad9.net": ("9.9.9.9",),
                "unfiltered.adguard-dns.com":
                    ("94.140.14.140",),
                "doh.opendns.com": ("146.112.41.2",)})
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        cloudflare_calls = [
            ip for ip, _port in harness.calls
            if ip in ("162.159.36.1",
                      "2606:4700:4700::1111")]
        self.assertEqual(cloudflare_calls[0], "162.159.36.1",
                         harness.calls)
        for (ip, port), timeout in harness.connect_timeouts:
            if port == 443 and ip in PINNED + (
                    "162.159.36.1", "2606:4700:4700::1111"):
                self.assertLessEqual(timeout, 1.5 + 1e-9,
                                     (ip, timeout))

    def test_opendns_pinned_address_is_doh_address(self):
        harness = ProbeHarness(failures=egress_failures())
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        self.assertIn(("146.112.41.2", 443), harness.calls)
        self.assertNotIn("208.67.222.222",
                         [c[0] for c in harness.calls])
        self.assertNotIn("208.67.220.220",
                         [c[0] for c in harness.calls])
        self.assertIn("doh.opendns.com answered",
                      out["dot_error"])

    def test_doh_query_id_zero_and_strict_question(self):
        harness = ProbeHarness(failures=egress_failures())
        out = harness.run()
        self.assertTrue(out["dot_ok"], out)
        wires = []
        for host, path, _headers in harness.requests:
            if host in PROVIDERS and "dns=" in path:
                wires.append(base64.urlsafe_b64decode(
                    path.split("dns=", 1)[1] + "=="))
        self.assertTrue(wires)
        for wire in wires:
            self.assertEqual(wire[:2], b"\x00\x00")
        # A zero-ID answer with a wrong qname is still
        # rejected for every provider: no quorum, not ready.
        tampered = {
            host: {"A": [NODE_IP], "AAAA": [],
                   "tamper": "wrong_qname"}
            for host in PROVIDERS}
        out = ProbeHarness(
            providers=tampered,
            failures=egress_failures()).run()
        self.assertFalse(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)

    def test_a_aaaa_asked_in_parallel(self):
        class SlowHarness(ProbeHarness):
            def _provider_body(self, host, wire):
                time.sleep(0.4)
                return super()._provider_body(host, wire)

        started = time.monotonic()
        out = SlowHarness(failures=egress_failures()).run()
        elapsed = time.monotonic() - started
        self.assertTrue(out["dot_ok"], out)
        # Sequential A+AAAA would take >= 0.8s per provider.
        self.assertLess(elapsed, 0.75, elapsed)

    def test_provider_errors_compact_cause_visible(self):
        failures = egress_failures()
        long_refused = ConnectionRefusedError(
            errno.ECONNREFUSED, "refused " + "x" * 500)
        for ip in PINNED:
            failures[(ip, 443)] = long_refused
        out = ProbeHarness(failures=failures).run()
        self.assertFalse(out["dot_ok"], out)
        error = out["dot_error"]
        for provider in PROVIDERS:
            self.assertIn(provider + " lookup failed", error)
        self.assertIn("refused", error)
        self.assertNotIn("x" * 100, error)
        self.assertLess(len(error), 2600, error)
        self.assertNotIn("; ", error)

    def test_rescue_deadline_and_lease_bounded_larger(self):
        self.assertGreater(
            panel._EXTERNAL_PROBE_PUBLIC_RECORD_SECONDS, 10.0)
        self.assertLessEqual(
            panel._EXTERNAL_PROBE_PUBLIC_RECORD_SECONDS, 30.0)
        self.assertGreaterEqual(
            panel._EXTERNAL_PROBE_CLAIM_LEASE_SECONDS,
            40 + panel._EXTERNAL_PROBE_PUBLIC_RECORD_SECONDS
            + 10)


class PanelToNodeRescueTest(unittest.TestCase):
    def test_dot_timeout_healthy_control_verified_ready(self):
        # Round 48: only silent failures rescue; a definite
        # refused is pinned in the round48 parity tests.
        refused = TimeoutError(errno.ETIMEDOUT, "timed out")
        out = ProbeHarness(failures={
            (NODE_IP, 853): refused}).run(dot_port=853,
                                           doh_port=0)
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("panel-to-node", out["dot_error"])
        self.assertIn("public record verified over DoH/443",
                      out["dot_error"])
        self.assertIn("not on a successful outside dial",
                      out["dot_error"])
        self.assertNotIn("externally verified",
                         out["dot_error"])

    def test_dot_timeout_wrong_record_definite(self):
        # Round 48: only silent failures rescue; a definite
        # refused is pinned in the round48 parity tests.
        refused = TimeoutError(errno.ETIMEDOUT, "timed out")
        wrong = {"A": [WRONG_IP], "AAAA": []}
        out = ProbeHarness(
            providers={host: dict(wrong)
                       for host in PROVIDERS},
            failures={(NODE_IP, 853): refused}).run(
                dot_port=853, doh_port=0)
        self.assertFalse(out["dot_ok"], out)
        self.assertFalse(out["dot_inconclusive"], out)
        self.assertIn("public record mismatch",
                      out["dot_error"])

    def test_dot_timeout_unverifiable_record_not_ready(self):
        # Round 48: only silent failures rescue; a definite
        # refused is pinned in the round48 parity tests.
        refused = TimeoutError(errno.ETIMEDOUT, "timed out")
        failures = {(NODE_IP, 853): refused}
        for ip in PINNED:
            failures[(ip, 443)] = refused
        out = ProbeHarness(failures=failures).run(
            dot_port=853, doh_port=0)
        self.assertFalse(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("two-provider quorum", out["dot_error"])

    def test_doh_443_timeout_healthy_control_verified(self):
        # Round 48: only silent failures rescue; a definite
        # refused is pinned in the round48 parity tests.
        refused = TimeoutError(errno.ETIMEDOUT, "timed out")
        out = ProbeHarness(failures={
            (NODE_IP, 443): refused}).run(doh_port=443,
                                           dot_port=0)
        self.assertTrue(out["doh_ok"], out)
        self.assertTrue(out["doh_inconclusive"], out)
        self.assertIn("panel-to-node", out["doh_error"])
        self.assertIn("not on a successful outside dial",
                      out["doh_error"])

    def test_hung_candidate_deadline_leg_rescues(self):
        deadline = OSError("external probe deadline exceeded")
        out = ProbeHarness(failures={
            (NODE_IP, 853): deadline}).run(dot_port=853,
                                            doh_port=0)
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("hung candidate", out["dot_error"])

    def test_hung_candidate_deadline_control_rescues(self):
        # Round 48: only silent failures rescue; a definite
        # refused is pinned in the round48 parity tests.
        refused = TimeoutError(errno.ETIMEDOUT, "timed out")
        deadline = OSError("external probe deadline exceeded")
        out = ProbeHarness(failures={
            (NODE_IP, 853): refused,
            ("8.8.4.4", 853): deadline}).run(dot_port=853,
                                              doh_port=0)
        self.assertTrue(out["dot_ok"], out)
        self.assertTrue(out["dot_inconclusive"], out)
        self.assertIn("control DoT probe also failed",
                      out["dot_error"])


class _ClientBase(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        self.panel = self.client.app.panel_app

    def conn(self):
        conn = sqlite3.connect(self.client.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def insert_gateway(self, conn, hostname=HOSTNAME,
                       acme=HOSTNAME):
        conn.execute(
            "INSERT INTO gateways(id,name,server_ip,"
            "owner_reseller_id,acme_domain,acme_status,"
            "cert_not_after,doh_enabled,dot_enabled,"
            "doh_running,dot_running,transports_hostname,"
            "doh_port,dot_port,external_dot_probe_ok,"
            "external_doh_probe_ok,external_probe_checked_at,"
            "enabled,approval_status,created_at,updated_at) "
            "VALUES('gw1','gw1',?,'',?,'issued:' || ?,?,1,1,"
            "1,1,?,8443,853,0,0,?,1,'approved',?,?)",
            (NODE_IP, acme, acme, CERT_OK, hostname,
             NOW - 100, NOW, NOW))
        conn.commit()


class HostnameFallbackTest(_ClientBase):
    def _captured_host(self, gateway, fields):
        captured = {}
        done = threading.Event()

        def fake_probe(host, doh_port, dot_port,
                       override_url="", fallback_ip="",
                       proven_ips=None):
            captured["host"] = host
            done.set()
            return {"dot_ok": True, "doh_ok": True,
                    "dot_error": "", "doh_error": "",
                    "dot_inconclusive": False,
                    "doh_inconclusive": False,
                    "dot_network": False, "doh_network": False,
                    "dot_skipped": False, "doh_skipped": False,
                    "override_ok": False, "override_error": "",
                    "override_network": False,
                    "override_skipped": True}

        app = types.SimpleNamespace(cfg={"db_path": ":memory:"})
        with mock.patch.object(
                panel, "_external_transport_probe", fake_probe):
            panel._maybe_external_transport_probe(
                app, gateway, fields, NOW)
            self.assertTrue(done.wait(5))
        return captured["host"]

    def _gateway(self, **over):
        gateway = {
            "id": "gw1", "approval_status": "approved",
            "enabled": 1, "dot_enabled": 1, "doh_enabled": 1,
            "guide_doh_url": "", "cert_not_after": CERT_OK,
            "doh_port": 8443, "dot_port": 853,
            "external_probe_checked_at": NOW - 61,
            "transports_hostname": HOSTNAME,
            "server_ip": NODE_IP, "last_reported_ip": "",
            "last_reported_secondary_ip": "",
            "acme_domain": HOSTNAME}
        gateway.update(over)
        return gateway

    def test_empty_hostname_falls_back_to_acme(self):
        fields = {"transports": {"hostname": "",
                                 "cert_not_after": CERT_OK},
                  "server_ip": NODE_IP,
                  "secondary_public_ip": "",
                  "doh_port": 0, "dot_port": 0}
        self.assertEqual(
            self._captured_host(self._gateway(), fields),
            HOSTNAME)

    def test_empty_hostname_falls_back_to_stored(self):
        fields = {"transports": {"hostname": "",
                                 "cert_not_after": CERT_OK},
                  "server_ip": NODE_IP,
                  "secondary_public_ip": "",
                  "doh_port": 0, "dot_port": 0}
        gateway = self._gateway(acme_domain="")
        self.assertEqual(
            self._captured_host(gateway, fields), HOSTNAME)

    def test_empty_report_preserves_stored_hostname(self):
        conn = self.conn()
        try:
            self.insert_gateway(conn)
            gateway = dict(conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone())
            fields = {
                "domain": "", "server_ip": NODE_IP,
                "secondary_public_ip": "", "version": "1.0.0",
                "arch": "", "client_count": 0,
                "usage_bytes": 0, "reported_status": "",
                "health_status": "", "health_message": None,
                "cpu_percent": None, "memory_percent": None,
                "disk_percent": None, "disk_free_mb": None,
                "update_status": None, "uptime_seconds": None,
                "applied_config_version": None, "stats": {},
                "error": None, "recent_queries": None,
                "doh_port": 0, "dot_port": 0,
                "transports": {
                    "hostname": "", "doh_running": True,
                    "dot_running": True, "available": True,
                    "error": "", "shared": False,
                    "doh_probe_ok": True, "dot_probe_ok": True,
                    "probe_checked_at": NOW,
                    "probe_error": "", "firewall_ok": True,
                    "firewall_error": "", "listeners": [],
                    "cert_not_after": CERT_OK,
                    "acme_status": "issued:" + HOSTNAME}}
            panel._record_gateway_report(
                conn, gateway, fields, NOW)
            conn.commit()
            row = dict(conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone())
            self.assertEqual(row["transports_hostname"],
                             HOSTNAME, row)
        finally:
            conn.close()

    def test_verdict_lands_with_acme_fallback_and_leg_cap(self):
        conn = self.conn()
        try:
            # Stored hostname empty, probe used acme_domain.
            self.insert_gateway(conn, hostname="")
            snapshot = {
                "host": HOSTNAME, "stored_host": "",
                "doh_port": 8443, "dot_port": 853,
                "doh_enabled": 1, "dot_enabled": 1,
                "cert_not_after": CERT_OK, "enabled": 1,
                "approval_status": "approved",
                "acme_domain": HOSTNAME, "override_url": "",
                "transports_due": True,
                "fallback_ip": NODE_IP,
                "proven_ips": [NODE_IP]}
            long_error = "external DoT " + "y" * 5000
            result = {
                "dot_ok": True, "doh_ok": True,
                "dot_error": long_error, "doh_error": "",
                "dot_inconclusive": True,
                "doh_inconclusive": True,
                "dot_network": False, "doh_network": False,
                "dot_skipped": False, "doh_skipped": False,
                "override_skipped": True}
            panel._write_external_probe_verdict(
                conn, "gw1", snapshot, result, NOW)
            conn.commit()
            row = dict(conn.execute(
                "SELECT * FROM gateways WHERE id='gw1'"
            ).fetchone())
            self.assertEqual(row["external_dot_probe_ok"], 1,
                             row)
            # Round 46: per-leg cap is 4096, not 1024.
            self.assertEqual(
                len(row["external_probe_error"]), 4096, row)
        finally:
            conn.close()


class UpdateJournalTest(_ClientBase):
    def journal(self, payload):
        path = panel._update_journal_path(self.panel)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        self.addCleanup(
            lambda: os.path.exists(path) and os.remove(path))
        return path

    def test_superseded_journal_no_rollback_no_blacklist(self):
        path = self.journal({
            "state": "pending_health", "version": "1.0.90",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW - 1})
        conn = self.panel.db()
        try:
            panel.set_setting(
                conn, "panel_update_last_result",
                "ok: آپدیت در حال انجام است")
            conn.commit()
            error = panel._recover_update_journal(
                self.panel, HERE, conn=conn, startup=True)
            self.assertEqual(error, "")
            self.assertFalse(os.path.exists(path))
            self.assertNotIn(
                "1.0.90", panel._blacklisted_versions(conn))
            self.assertEqual(
                panel.get_setting(
                    conn, "panel_update_applied_version"),
                panel.PANEL_VERSION)
            result = panel.get_setting(
                conn, "panel_update_last_result")
            self.assertTrue(result.startswith("ok: "), result)
            self.assertNotIn("در حال انجام است", result)
        finally:
            conn.close()

    def test_confirm_finalizes_last_result(self):
        self.journal({
            "state": "pending_health",
            "version": panel.PANEL_VERSION,
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW + 600})
        conn = self.panel.db()
        try:
            panel.set_setting(
                conn, "panel_update_last_result",
                "ok: آپدیت در پس‌زمینه در حال انجام است")
            conn.commit()
            error = panel._recover_update_journal(
                self.panel, HERE, conn=conn, startup=True)
            self.assertEqual(error, "")
            result = panel.get_setting(
                conn, "panel_update_last_result")
            self.assertIn("تأیید شد", result)
            self.assertNotIn("در حال انجام", result)
        finally:
            conn.close()

    def test_banner_only_current_install_before_deadline(self):
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW + 600})
        self.assertIsNotNone(
            panel._pending_health_banner_journal(self.panel))
        # Past deadline: no banner.
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW - 1})
        self.assertIsNone(
            panel._pending_health_banner_journal(self.panel))
        # Another install: no banner.
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": "/nonexistent.zip",
            "install_dir": "/somewhere/else",
            "deadline": NOW + 600})
        self.assertIsNone(
            panel._pending_health_banner_journal(self.panel))
        # Running version already past the target: no banner.
        self.journal({
            "state": "pending_health", "version": "1.0.90",
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW + 600})
        self.assertIsNone(
            panel._pending_health_banner_journal(self.panel))


class _TrickleResp:
    def __init__(self, chunk=b"x" * 10, delay=0.05):
        self.headers = {"Content-Length": "10000000"}
        self.status = 200
        self.chunk = chunk
        self.delay = delay

    def read(self, size):
        time.sleep(self.delay)
        return self.chunk

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class DownloadBoundTest(unittest.TestCase):
    URL = ("https://github.com/RMDxRambod/RMD-Panel/"
           "releases/download/v9.9.9/RMD-PANEL-Host-cPanel.zip")

    def test_min_throughput_aborts_trickle(self):
        started = time.monotonic()
        with self.assertRaises(
                panel._UpdateDownloadError) as caught:
            panel._download_update_bytes(
                self.URL, 50 * 1024 * 1024,
                opener=lambda url, headers=None: _TrickleResp(),
                max_attempts=4, backoff_seconds=0,
                overall_deadline_seconds=30,
                min_throughput_bps=10000,
                throughput_window_seconds=0.2)
        self.assertTrue(caught.exception.download_deadline)
        self.assertIn("too slow", str(caught.exception))
        self.assertLess(time.monotonic() - started, 5)

    def test_overall_deadline_aborts_trickle(self):
        started = time.monotonic()
        with self.assertRaises(
                panel._UpdateDownloadError) as caught:
            panel._download_update_bytes(
                self.URL, 50 * 1024 * 1024,
                opener=lambda url, headers=None: _TrickleResp(),
                max_attempts=4, backoff_seconds=0,
                overall_deadline_seconds=0.25,
                min_throughput_bps=0)
        self.assertTrue(caught.exception.download_deadline)
        self.assertIn("deadline exceeded",
                      str(caught.exception))
        self.assertLess(time.monotonic() - started, 5)

    def test_zip_candidates_share_one_deadline(self):
        calls = []

        def opener(url, headers=None):
            calls.append(url)
            return _TrickleResp()

        with mock.patch.object(
                panel, "_UPDATE_DOWNLOAD_DEADLINE_SECONDS",
                0.25):
            with self.assertRaises(
                    panel._UpdateDownloadError) as caught:
                panel._download_update_zip(
                    {"version": "9.9.9", "zip_url": self.URL,
                     "sha256": ""}, opener=opener)
        self.assertTrue(caught.exception.download_deadline)
        # Round 66: a stalled candidate hands its partial to
        # the next candidate instead of killing the update.
        self.assertGreaterEqual(len(calls), 1, calls)
        self.assertLessEqual(len(calls), 2, calls)


class AutoUpdateBackoffTest(_ClientBase):
    def _enable(self, conn):
        panel.set_setting(conn, "auto_update_enabled", "1")
        panel.set_setting(
            conn, "auto_update_last_attempt_at", "")
        conn.commit()

    def test_check_failure_short_backoff_then_retry(self):
        conn = self.panel.db()
        try:
            self._enable(conn)
            with mock.patch.object(
                    panel, "panel_update_status",
                    return_value={"available": False,
                                  "check_failed": True}):
                self.assertFalse(
                    panel.process_auto_update(self.panel, conn))
            stamp = int(panel.get_setting(
                conn, "auto_update_last_attempt_at"))
            self.assertEqual(
                stamp, NOW - 6 * 3600
                + panel._AUTO_UPDATE_RETRY_SECONDS)
            # After the short backoff it retries (and a
            # successful check then takes the full slot).
            self.clock[0] = NOW + \
                panel._AUTO_UPDATE_RETRY_SECONDS + 1
            with mock.patch.object(
                    panel, "panel_update_status",
                    return_value={"available": False,
                                  "check_failed": False}):
                self.assertFalse(
                    panel.process_auto_update(self.panel, conn))
            stamp = int(panel.get_setting(
                conn, "auto_update_last_attempt_at"))
            self.assertEqual(stamp, self.clock[0])
        finally:
            conn.close()

    def test_busy_apply_short_backoff(self):
        conn = self.panel.db()
        try:
            self._enable(conn)
            with mock.patch.object(
                    panel, "panel_update_status",
                    return_value={"available": True,
                                  "check_failed": False}), \
                    mock.patch.object(
                        panel, "apply_panel_update",
                        return_value=(
                            False,
                            "آپدیت یا برگشت دیگری همین حالا "
                            "در حال انجام است؛ چند لحظه بعد "
                            "دوباره تلاش کنید.")):
                self.assertFalse(
                    panel.process_auto_update(self.panel, conn))
            stamp = int(panel.get_setting(
                conn, "auto_update_last_attempt_at"))
            self.assertEqual(
                stamp, NOW - 6 * 3600
                + panel._AUTO_UPDATE_RETRY_SECONDS)
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
