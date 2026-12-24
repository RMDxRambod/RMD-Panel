#!/usr/bin/env python3
"""rmd CLI: IP-certificate status line and IP-mode auto_cert.

The binary writes /opt/whiteprivatedns/certs/acme/ip-cert-status.json
(ip, state, https, not_after, last_attempt_at, last_error_fa,
next_retry_at). ``rmd status`` shows one Persian line from it when the
file exists, ``rmd show-info`` prints https only when it is really
active, and switching to IP mode keeps auto_cert on so the binary
issues/renews the short-lived IP certificate.

Run with ``python3 tests/scripts/test_rmd_cli_ip_cert.py``.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "rmd.sh"


class IpCertStatusLineTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def _run_line(self, tmp, data):
        status = Path(tmp) / "ip-cert-status.json"
        if data is None:
            status.unlink(missing_ok=True)
        else:
            if isinstance(data, str):
                status.write_text(data, encoding="utf-8")
            else:
                status.write_text(json.dumps(data, ensure_ascii=False),
                                  encoding="utf-8")
        match = re.search(r"(ip_cert_status_line\(\) \{.*?\n\})\n",
                          self.text, re.S)
        self.assertIsNotNone(match, "ip_cert_status_line not found")
        script = (f'IP_CERT_STATUS_FILE="{status}"\n'
                  + match.group(1) + "\nip_cert_status_line\n")
        resp = subprocess.run(["bash", "-c", script],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        return resp.stdout

    def test_status_all_shows_the_line(self):
        self.assertIn(
            "/opt/whiteprivatedns/certs/acme/ip-cert-status.json",
            self.text)
        status_all = re.search(r"(status_all\(\) \{.*?\n\})\n",
                               self.text, re.S)
        self.assertIsNotNone(status_all)
        self.assertIn("ip_cert_status_line", status_all.group(1))

    def test_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_line(tmp, {
                "ip": "203.0.113.8", "state": "valid", "https": True,
                "not_after": "2026-12-31T00:00:00Z",
                "last_error_fa": "", "next_retry_at": ""})
            self.assertIn("گواهی IP: معتبر تا 2026-12-31T00:00:00Z", out)
            self.assertIn("تمدید خودکار", out)

    def test_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_line(tmp, {
                "ip": "203.0.113.8", "state": "pending", "https": False,
                "not_after": "", "last_error_fa": "", "next_retry_at": ""})
            self.assertIn("در حال صدور", out)
            self.assertIn("فعلاً با HTTP", out)
            self.assertIn("پورت 80", out)

    def test_failed_with_reason_and_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_line(tmp, {
                "ip": "192.168.1.5", "state": "failed", "https": False,
                "not_after": "", "last_error_fa": "پورت 80 بسته است",
                "next_retry_at": "2026-12-24T21:00:00Z"})
            self.assertIn("صدور ناموفق", out)
            self.assertIn("علت: پورت 80 بسته است", out)
            self.assertIn("فعلاً با HTTP", out)
            self.assertIn("NAT", out)
            self.assertIn("تلاش بعدی: 2026-12-24T21:00:00Z", out)

    def test_disabled_and_missing_and_malformed(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_line(tmp, {
                "ip": "203.0.113.8", "state": "disabled", "https": False,
                "not_after": "", "last_error_fa": "", "next_retry_at": ""})
            self.assertIn("غیرفعال است", out)
            self.assertEqual(self._run_line(tmp, None), "")
            out = self._run_line(tmp, "{not json")
            self.assertIn("خوانده نشد", out)


class IpModeConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def test_ip_mode_keeps_auto_cert_on(self):
        self.assertNotIn('tls["auto_cert"] = False', self.text)
        self.assertIn('tls["ip_mode"] = True', self.text)

    def _show_info(self, tmp, status):
        panel = Path(tmp) / "panel"
        panel.mkdir()
        (panel / "config.json").write_text(json.dumps({
            "server": {"web_port": 44077, "admin_username": "admin"},
            "tls": {"domain": "", "ip_mode": True, "auto_cert": True},
        }), encoding="utf-8")
        status_file = Path(tmp) / "ip-cert-status.json"
        status_file.write_text(json.dumps(status, ensure_ascii=False),
                               encoding="utf-8")
        env = dict(os.environ)
        env.update({
            "RMD_PANEL_DIR": str(panel),
            "RMD_IP_CERT_STATUS_FILE": str(status_file),
            "RMD_CTRL_SOCK": str(Path(tmp) / "none.sock"),
            "RMD_PUBLIC_IP": "203.0.113.9",
        })
        resp = subprocess.run(["bash", str(SCRIPT), "show-info"],
                              capture_output=True, text=True, env=env,
                              timeout=60)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        return resp.stdout

    def test_show_info_https_when_cert_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._show_info(tmp, {
                "ip": "203.0.113.8", "state": "valid", "https": True,
                "not_after": "2026-12-31T00:00:00Z",
                "last_error_fa": "", "next_retry_at": ""})
            self.assertIn("https://203.0.113.8:44077", out)
            self.assertIn("گواهی IP: معتبر تا", out)

    def test_show_info_http_with_reason_when_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._show_info(tmp, {
                "ip": "192.168.1.5", "state": "failed", "https": False,
                "not_after": "", "last_error_fa": "پورت 80 بسته است",
                "next_retry_at": ""})
            # The private/NAT address from the failed attempt is not
            # printed as the panel address.
            self.assertIn("http://203.0.113.9:44077", out)
            self.assertNotIn("192.168.1.5", out)
            self.assertIn("صدور ناموفق", out)


if __name__ == "__main__":
    unittest.main()
