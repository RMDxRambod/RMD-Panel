#!/usr/bin/env python3
"""RMD panel installer: open source, no activation, no master leak.

The installer must not ask for any key, must not name or address a
private master panel, must not offer any override for the download
source/checksum, and must migrate legacy settings out of an existing
install's config.

Run with ``python3 tests/scripts/test_rmd_installer.py``.
"""

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install-rmd-panel.sh"

FORBIDDEN = [
    "RAMBOD PANEL",
    "پنل مستر",
    "پنل مرکزی",
    "--public-key",
    "--release-url",
    "--binary-file",
    "--sha256",
    "RMD_RELEASE",
    "RMD_BINARY",
    "RMD_SKIP",
    "ALLOW_MISSING",
]


def run_installer(args, env_extra=None):
    env = dict(os.environ)
    env.update(env_extra or {})
    return subprocess.run(
        ["bash", str(SCRIPT)] + args,
        capture_output=True, text=True, env=env, timeout=60,
        stdin=subprocess.DEVNULL)


class InstallerStaticTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def test_no_master_leak_or_overrides_in_script(self):
        for needle in FORBIDDEN:
            self.assertNotIn(needle, self.text, needle)

    def test_fresh_config_has_no_retired_block(self):
        self.assertNotIn('"retired_model": {', self.text)

    def test_help_is_clean(self):
        resp = run_installer(["--help"])
        self.assertEqual(resp.returncode, 0, resp.stderr)
        for needle in FORBIDDEN:
            self.assertNotIn(needle, resp.stdout, needle)

    def test_override_options_rejected(self):
        for args in (["--public-key", "x"],
                     ["--release-url", "https://evil.example/x"],
                     ["--sha256", "0" * 64],
                     ["--binary-file", "/tmp/x"]):
            resp = run_installer(args)
            self.assertNotEqual(resp.returncode, 0, args)
            self.assertIn("گزینهٔ ناشناخته", resp.stderr, args)

    def test_final_access_box_and_show_info(self):
        # The operator must not hunt through journalctl for the login:
        # install/update ends with a clear box (full URL incl. hidden
        # path, admin username, password) and --show-info re-prints it.
        for needle in ("--show-info", "print_access_box", "wait_admin_path",
                       "اطلاعات ورود پنل", "آدرس کامل پنل", "نام کاربری",
                       "رمز عبور", "دیدن دوباره"):
            self.assertIn(needle, self.text, needle)
        self.assertIn('print_access_box "http" "${PUBLIC_IP', self.text)
        self.assertIn('print_access_box "https" "${DOMAIN}"', self.text)
        # IP mode must print the real server IP, never a bind address.
        self.assertNotIn('print_access_box "http" "0.0.0.0"', self.text)
        self.assertNotIn('print_access_box "http" "127.0.0.1"', self.text)

    def test_access_box_renders_full_credentials(self):
        match = re.search(
            r"(print_access_box\(\) \{.*?\n\})\n", self.text, re.S)
        self.assertIsNotNone(match, "print_access_box not found")
        script = (
            "info() { printf '%s\\n' \"$*\"; }\n"
            "warn() { printf '%s\\n' \"$*\" >&2; }\n"
            + match.group(1) + "\n"
            "print_access_box http 203.0.113.8 44077 "
            "0123456789abcdef admin s3cret-pass\n")
        resp = subprocess.run(["bash", "-c", script],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(resp.returncode, 0, resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn(
            "http://203.0.113.8:44077/0123456789abcdef/dash/", out)
        self.assertIn("admin", out)
        self.assertIn("s3cret-pass", out)
        self.assertIn("--show-info", out)
        self.assertNotIn("0.0.0.0", out)
        self.assertNotIn("localhost", out)


@unittest.skipUnless(
    os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0
    and shutil.which("systemctl") and Path("/etc/os-release").exists()
    and re.search(r'ID=(ubuntu|debian)',
                  Path("/etc/os-release").read_text()),
    "dry-run needs root on Ubuntu/Debian with systemd")
class InstallerDryRunTest(unittest.TestCase):
    def test_dry_run_clean_and_env_overrides_ignored(self):
        resp = run_installer(
            ["--domain", "panel.rmd-test.ir", "--dry-run"],
            env_extra={
                "RMD_RETIRED_PUBLIC_KEY": "attacker-key",
                "RMD_RETIRED_SERVER_URL": "https://evil.example.com",
                "RMD_RELEASE_URL": "https://evil.example.com/x",
                "RMD_RELEASE_SHA256": "0" * 64,
                "RMD_BINARY_FILE": "/tmp/evil",
                "RMD_SKIP_RETIRED": "1",
            })
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        for needle in FORBIDDEN + ["evil.example.com", "attacker-key"]:
            self.assertNotIn(needle, out, needle)
        self.assertIn("dry-run", out)

    def test_example_domain_rejected(self):
        resp = run_installer(["--domain", "panel.example.com", "--dry-run"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("مثالی است", resp.stdout + resp.stderr)
        self.assertIn("--ip", resp.stdout + resp.stderr)

    def test_ip_mode_dry_run(self):
        resp = run_installer(["--ip", "--dry-run"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("نصب روی IP", resp.stdout + resp.stderr)


class LegacyConfigMigrationTest(unittest.TestCase):
    """Run the exact migration snippet shipped in the installer."""

    def migration_snippet(self):
        text = SCRIPT.read_text(encoding="utf-8")
        blocks = re.findall(r"<<'PYEOF'\n(.*?)\nPYEOF", text, re.S)
        for block in blocks:
            if "retired" in block and "want_domain" in block:
                return block
        self.fail("migration heredoc not found")

    def test_retired_block_removed_rest_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({
                "server": {"web_port": 8444, "admin_username": "admin"},
                "tls": {"domain": "panel.example.com"},
                "retired_model": {
                    "public_key": "old-key",
                    "server_url": "https://old.example.com",
                },
            }), encoding="utf-8")
            os.chmod(path, 0o600)
            resp = subprocess.run(
                [sys.executable, "-", str(path)],
                input=self.migration_snippet(),
                capture_output=True, text=True, timeout=30)
            self.assertEqual(resp.returncode, 0, resp.stderr)
            cfg = json.loads(path.read_text(encoding="utf-8"))
            self.assertNotIn("retired_model", cfg)
            self.assertEqual(cfg["server"]["web_port"], 8444)
            self.assertEqual(cfg["tls"]["domain"], "panel.example.com")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_ip_mode_clears_example_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({
                "server": {"web_port": 44077},
                "tls": {"domain": "panel.example.com", "auto_cert": True},
            }), encoding="utf-8")
            resp = subprocess.run(
                [sys.executable, "-", str(path), "", "1"],
                input=self.migration_snippet(),
                capture_output=True, text=True, timeout=30)
            self.assertEqual(resp.returncode, 0, resp.stderr)
            cfg = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(cfg["tls"]["domain"], "")
            self.assertIs(cfg["tls"]["auto_cert"], False)
            # ip_mode is the explicit opt-in that makes the binary bind
            # 0.0.0.0 instead of failing closed to loopback.
            self.assertIs(cfg["tls"]["ip_mode"], True)

    def test_malformed_config_left_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text("{not json", encoding="utf-8")
            resp = subprocess.run(
                [sys.executable, "-", str(path)],
                input=self.migration_snippet(),
                capture_output=True, text=True, timeout=30)
            self.assertEqual(resp.returncode, 0, resp.stderr)
            self.assertEqual(path.read_text(encoding="utf-8"), "{not json")


if __name__ == "__main__":
    unittest.main()
