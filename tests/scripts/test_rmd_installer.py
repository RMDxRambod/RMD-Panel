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
        # IP mode prints https only when the binary's IP-certificate
        # status says https is really active, otherwise http + reason.
        self.assertIn(
            'print_access_box "${IP_SCHEME}" "${IP_HOST', self.text)
        self.assertIn('print_access_box "https" "${DOMAIN}"', self.text)
        self.assertIn(
            "/opt/whiteprivatedns/certs/acme/ip-cert-status.json",
            self.text)
        self.assertIn("wait_for_ip_cert_status", self.text)
        self.assertIn("print_ip_cert_status_lines", self.text)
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
            "http://203.0.113.8:44077/0123456789abcdef/ui/", out)
        self.assertIn("admin", out)
        self.assertIn("s3cret-pass", out)
        self.assertIn("--show-info", out)
        self.assertNotIn("0.0.0.0", out)
        self.assertNotIn("localhost", out)


class RollbackTest(unittest.TestCase):
    """daemon-reload/restart failure must roll back and reactivate."""

    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def test_daemon_reload_and_restart_failures_roll_back(self):
        for needle in ("if ! systemctl daemon-reload; then",
                       'if ! systemctl restart "${SERVICE_NAME}"; then'):
            start = self.text.index(needle)
            branch = self.text[start:start + 1200]
            self.assertIn("rollback_previous_panel", branch, needle)
            self.assertIn("فعال است", branch, needle)

    def _extract(self, name):
        # One-liner definitions first (warn/die/...): the block
        # pattern below would otherwise run past their closing
        # brace into the next function.
        match = re.search(rf"^({name}\(\)\s*\{{.*\}})\s*$",
                          self.text, re.M)
        if match is None:
            match = re.search(rf"({name}\(\) \{{.*?\n\}})\n",
                              self.text, re.S)
        self.assertIsNotNone(match, name)
        return match.group(1)

    def _helpers(self):
        # Every real installer helper the extracted functions call,
        # so the fixture runs the shipped code instead of stubs.
        # Round 9 added safe_write/safe_copy (rollback, update-state
        # sync) and require_real_backups_dir (pre-update backup);
        # rollback also reaches enable_or_warn and sync_update_state.
        return "\n".join(self._extract(name) for name in (
            "warn", "die", "fsync_path", "atomic_replace",
            "safe_write", "safe_copy", "require_real_backups_dir",
            "enable_or_warn", "prev_pin_field", "verify_prev_pin",
            "sync_update_state")) + "\n"

    def _run_rollback(self, tmp, fail_reload=False, with_prev=True,
                      prev_is_symlink=False, unit_is_symlink=False):
        base = Path(tmp)
        install_dir = base / "opt/rmd-panel"
        env_dir = base / "etc/rmd-panel"
        unit_file = base / "etc/systemd/system/rmd-panel.service"
        prev_unit_file = env_dir / "rmd-panel.unit.prev"
        state = base / "state"
        stub_bin = base / "stub-bin"
        for d in (install_dir, env_dir, unit_file.parent, state, stub_bin):
            d.mkdir(parents=True, exist_ok=True)
        (install_dir / "rmd-panel").write_text("new-binary\n")
        (install_dir / "data.db").write_text("victim-db\n")
        (install_dir / "config.json").write_text("{}\n")
        (env_dir / "rmd-panel.env").write_text("X=1\n")
        if with_prev:
            (install_dir / "rmd-panel.prev").write_text("old-binary\n")
            import hashlib as _h
            _sha = _h.sha256(b"old-binary\n").hexdigest()
            (env_dir / "rmd-panel.prev.pin").write_text(
                f"{_sha} v1.0.46\n")
            if prev_is_symlink:
                fake = base / "fake-unit"
                fake.write_text("[Service]\nExecStart=/bin/evil\n")
                prev_unit_file.symlink_to(fake)
            else:
                prev_unit_file.write_text("old-unit\n")
        if unit_is_symlink:
            unit_file.symlink_to(install_dir / "data.db")
        else:
            unit_file.write_text("new-unit\n")
        if fail_reload:
            (state / "fail-reload").write_text("1\n")
        systemctl = stub_bin / "systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            f'echo "systemctl $*" >> "{state}/systemctl.log"\n'
            'case "$1" in\n'
            f'  daemon-reload) [ -f "{state}/fail-reload" ] && exit 1 ;;\n'
            f'  restart) touch "{state}/active" ;;\n'
            f'  stop) rm -f "{state}/active" ;;\n'
            f'  is-active) [ -f "{state}/active" ] || exit 3 ;;\n'
            "esac\n"
            "exit 0\n")
        os.chmod(systemctl, 0o755)
        sleep = stub_bin / "sleep"
        sleep.write_text("#!/bin/sh\nexit 0\n")
        os.chmod(sleep, 0o755)
        script = (
            "set -u\n"
            f'INSTALL_DIR="{install_dir}"\n'
            'SERVICE_NAME="rmd-panel"\n'
            'SERVICE_USER="rmd-panel"\n'
            f'UNIT_FILE="{unit_file}"\n'
            f'PREV_UNIT_FILE="{prev_unit_file}"\n'
            f'ENV_FILE="{env_dir}/rmd-panel.env"\n'
            f'ENV_DIR="{env_dir}"\n'
            f'PREV_PIN_FILE="{env_dir}/rmd-panel.prev.pin"\n'
            'BACKUP_DIR=""\n'
            + self._helpers()
            # Identity health itself is covered by
            # test_panel_health; here it mirrors the stub unit.
            + f'panel_health_check() {{ [ -f "{state}/active" ]; }}\n'
            + 'binary_version_of() { echo "v1.0.47"; }\n'
            + self._extract("rollback_previous_panel") + "\n"
            "rollback_previous_panel\n")
        env = dict(os.environ)
        env["PATH"] = f"{stub_bin}:{env['PATH']}"
        resp = subprocess.run(["bash", "-c", script], capture_output=True,
                              text=True, env=env, timeout=30)
        return resp, install_dir, unit_file, state

    def test_rollback_reactivates_previous_even_if_reload_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            resp, install_dir, unit_file, state = self._run_rollback(
                tmp, fail_reload=True)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            self.assertEqual(
                (install_dir / "rmd-panel").read_text(), "old-binary\n")
            self.assertEqual(unit_file.read_text(), "old-unit\n")
            self.assertTrue((state / "active").exists())
            log = (state / "systemctl.log").read_text()
            self.assertLess(log.index("daemon-reload"),
                            log.index("restart rmd-panel"))

    def test_rollback_without_previous_binary_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            resp, install_dir, unit_file, state = self._run_rollback(
                tmp, with_prev=False)
            self.assertNotEqual(resp.returncode, 0)
            self.assertEqual(
                (install_dir / "rmd-panel").read_text(), "new-binary\n")
            self.assertEqual(unit_file.read_text(), "new-unit\n")
            self.assertFalse((state / "active").exists())

    def test_prev_unit_file_lives_in_root_only_dir(self):
        # INSTALL_DIR is writable by the service user: a prev-unit file
        # there could be a planted symlink (root cp writes through it
        # onto data.db/config) or fake content rollback would install
        # as the root unit. It must live under the root-only ENV_DIR.
        match = re.search(r'^PREV_UNIT_FILE="([^"]+)"', self.text, re.M)
        self.assertIsNotNone(match, "PREV_UNIT_FILE definition not found")
        self.assertEqual(match.group(1), "${ENV_DIR}/rmd-panel.unit.prev")
        self.assertNotIn("INSTALL_DIR", match.group(1))
        self.assertIn("\nsave_prev_unit\n", self.text)

    def test_rollback_ignores_symlinked_prev_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            resp, install_dir, unit_file, state = self._run_rollback(
                tmp, prev_is_symlink=True)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            self.assertEqual(
                (install_dir / "rmd-panel").read_text(), "old-binary\n")
            # Fake unit content behind the symlink is not installed.
            self.assertEqual(unit_file.read_text(), "new-unit\n")
            self.assertNotIn("evil", unit_file.read_text())

    def test_rollback_does_not_write_through_unit_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            resp, install_dir, unit_file, state = self._run_rollback(
                tmp, unit_is_symlink=True)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            self.assertEqual(
                (install_dir / "data.db").read_text(), "victim-db\n")
            self.assertFalse(unit_file.is_symlink())
            self.assertEqual(unit_file.read_text(), "old-unit\n")

    def _run_save_prev_unit(self, tmp, unit_is_symlink=False):
        base = Path(tmp)
        install_dir = base / "opt/rmd-panel"
        env_dir = base / "etc/rmd-panel"
        unit_file = base / "etc/systemd/system/rmd-panel.service"
        prev_unit_file = env_dir / "rmd-panel.unit.prev"
        for d in (install_dir, env_dir, unit_file.parent):
            d.mkdir(parents=True, exist_ok=True)
        (install_dir / "config.json").write_text("victim-config\n")
        (install_dir / "data.db").write_text("victim-db\n")
        # Planted symlinks: legacy prev-unit path and the destination.
        (install_dir / ".rmd-panel.unit.prev").symlink_to(
            install_dir / "data.db")
        prev_unit_file.symlink_to(install_dir / "config.json")
        if unit_is_symlink:
            fake = base / "fake-unit"
            fake.write_text("[Service]\nExecStart=/bin/evil\n")
            unit_file.symlink_to(fake)
        else:
            unit_file.write_text("old-unit\n")
        script = (
            "set -eu\n"
            f'INSTALL_DIR="{install_dir}"\n'
            f'UNIT_FILE="{unit_file}"\n'
            f'PREV_UNIT_FILE="{prev_unit_file}"\n'
            + self._helpers()
            + self._extract("save_prev_unit") + "\n"
            "save_prev_unit\n")
        resp = subprocess.run(["bash", "-c", script], capture_output=True,
                              text=True, timeout=30)
        return resp, install_dir, prev_unit_file

    def test_save_prev_unit_does_not_follow_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            resp, install_dir, prev_unit_file = self._run_save_prev_unit(tmp)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            self.assertEqual(
                (install_dir / "config.json").read_text(),
                "victim-config\n")
            self.assertEqual(
                (install_dir / "data.db").read_text(), "victim-db\n")
            self.assertFalse(
                (install_dir / ".rmd-panel.unit.prev").exists())
            self.assertFalse(prev_unit_file.is_symlink())
            self.assertEqual(prev_unit_file.read_text(), "old-unit\n")

    def test_save_prev_unit_skips_symlinked_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            resp, install_dir, prev_unit_file = self._run_save_prev_unit(
                tmp, unit_is_symlink=True)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            self.assertFalse(prev_unit_file.exists())
            self.assertEqual(
                (install_dir / "config.json").read_text(),
                "victim-config\n")

    def test_pre_update_backup_config_env_before_rewrite(self):
        # Ordering: the config/env phase of the pre-update backup runs
        # before the config migration and the env rewrite, so the
        # backup holds the pre-update state, not the rewritten one.
        backup_at = self.text.index("\n    backup_pre_update config\n")
        migration_at = self.text.index("مهاجرت امن کانفیگ قدیمی")
        env_rewrite_at = self.text.index(
            "printf '# RMD PANEL: no environment variables are required.\\n'")
        self.assertLess(backup_at, migration_at)
        self.assertLess(backup_at, env_rewrite_at)
        # Behaviour: phase two (data) must not overwrite the config/env
        # captured in phase one.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            install_dir = base / "opt/rmd-panel"
            env_dir = base / "etc/rmd-panel"
            install_dir.mkdir(parents=True)
            env_dir.mkdir(parents=True)
            (install_dir / "config.json").write_text("old-config\n")
            (install_dir / "data.db").write_text("db\n")
            (install_dir / "master.key").write_text("key\n")
            (env_dir / "rmd-panel.env").write_text("old-env\n")
            script = (
                "set -eu\n"
                # install -d -o root ... needs root; stub it out.
                "install() { local skip=0 a; for a in \"$@\"; do "
                "if [ \"$skip\" = 1 ]; then skip=0; continue; fi; "
                "case \"$a\" in -o|-g|-m) skip=1 ;; -*) ;; "
                "*) mkdir -p \"$a\" ;; esac; done; }\n"
                f'INSTALL_DIR="{install_dir}"\n'
                f'ENV_FILE="{env_dir}/rmd-panel.env"\n'
                'BACKUP_DIR=""\n'
                + self._helpers()
                + self._extract("copy_into_backup") + "\n"
                + self._extract("backup_pre_update") + "\n"
                "backup_pre_update config\n"
                f'printf "new-config\\n" > "{install_dir}/config.json"\n'
                f'printf "new-env\\n" > "{env_dir}/rmd-panel.env"\n'
                "backup_pre_update data\n"
                'printf "BACKUP_DIR=%s\\n" "${BACKUP_DIR}"\n')
            resp = subprocess.run(["bash", "-c", script],
                                  capture_output=True, text=True,
                                  timeout=30)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            backup_dir = Path(resp.stdout.strip().split("=", 1)[1])
            self.assertEqual(
                (backup_dir / "config.json").read_text(), "old-config\n")
            self.assertEqual(
                (backup_dir / "rmd-panel.env").read_text(), "old-env\n")
            self.assertEqual((backup_dir / "data.db").read_text(), "db\n")
            self.assertEqual(
                (backup_dir / "master.key").read_text(), "key\n")
            for name in ("config.json", "rmd-panel.env", "data.db",
                         "master.key"):
                self.assertEqual(
                    stat.S_IMODE(os.stat(backup_dir / name).st_mode),
                    0o600, name)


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
            # auto_cert stays on in IP mode so the binary issues and
            # renews the short-lived certificate for the IP itself.
            self.assertIs(cfg["tls"]["auto_cert"], True)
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


class IpCertificateTest(unittest.TestCase):
    """IP mode: automatic short-lived IP certificate, honest limits."""

    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def test_help_and_messages_are_not_absolute_about_no_cert(self):
        resp = run_installer(["--help"])
        self.assertEqual(resp.returncode, 0, resp.stderr)
        for needle in ("گواهی کوتاه‌عمر", "حدود\n                          ۶ روز",
                       "تمدید خودکار", "پورت 80",
                       "443/80/88/8443", "پورت 8443",
                       "https://IP", "دامنه مطمئن‌تر است",
                       "موقت با\n                          HTTP می‌ماند",
                       "دوره‌ای دوباره تلاش می‌کند"):
            self.assertIn(needle, resp.stdout, needle)
        for gone in ("حالت IP گواهی HTTPS ندارد",
                     "مینی‌اپ تلگرام، وبهوک ربات و گواهی HTTPS دامنهٔ واقعی",
                     "بدون گواهی", "AUTO_CERT=false"):
            self.assertNotIn(gone, self.text, gone)
        # Fresh IP config enables issuance too.
        self.assertIn("AUTO_CERT=true", self.text)

    def _extract(self, name):
        match = re.search(rf"({name}\(\) \{{.*?\n\}})\n", self.text, re.S)
        self.assertIsNotNone(match, name)
        return match.group(1)

    def _run_status(self, tmp, data, transition_to=None):
        status = Path(tmp) / "ip-cert-status.json"
        if data is not None:
            status.write_text(json.dumps(data, ensure_ascii=False),
                              encoding="utf-8")
        funcs = "\n".join(self._extract(name) for name in (
            "load_ip_cert_status", "wait_for_ip_cert_status",
            "print_ip_cert_status_lines"))
        script = (
            f'IP_CERT_STATUS_FILE="{status}"\n'
            "IP_CERT_POLL_ATTEMPTS=30\n"
            "IP_CERT_POLL_INTERVAL=0.1\n" + funcs + "\n")
        if transition_to is not None:
            payload = json.dumps(transition_to, ensure_ascii=False)
            script += (f"( sleep 0.35; printf '%s' '{payload}' "
                       f"> \"{status}\" ) &\n")
        script += (
            "wait_for_ip_cert_status\n"
            'echo "FOUND=$IP_CERT_FOUND STATE=$IP_CERT_STATE '
            'HTTPS=$IP_CERT_HTTPS IP=$IP_CERT_IP"\n'
            "print_ip_cert_status_lines\n")
        resp = subprocess.run(["bash", "-c", script],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        return resp.stdout

    def test_valid_status_prints_https_validity(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_status(tmp, {
                "ip": "203.0.113.8", "state": "valid", "https": True,
                "not_after": "2026-12-31T00:00:00Z",
                "last_attempt_at": "2026-12-24T00:00:00Z",
                "last_error_fa": "", "next_retry_at": ""})
            self.assertIn("STATE=valid HTTPS=true IP=203.0.113.8", out)
            self.assertIn("معتبر تا 2026-12-31T00:00:00Z", out)
            self.assertIn("تمدید خودکار", out)

    def test_failed_status_prints_http_reason_and_fix(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_status(tmp, {
                "ip": "192.168.1.5", "state": "failed", "https": False,
                "not_after": "", "last_attempt_at": "2026-12-24T00:00:00Z",
                "last_error_fa": "پورت 80 بسته است",
                "next_retry_at": "2026-12-24T21:00:00Z"})
            self.assertIn("STATE=failed HTTPS=false", out)
            self.assertIn("صدور گواهی IP ناموفق بود: پورت 80 بسته است",
                          out)
            self.assertIn("فعلاً با HTTP", out)
            self.assertIn("دوره‌ای دوباره تلاش می‌کند", out)
            self.assertIn("تلاش بعدی: 2026-12-24T21:00:00Z", out)
            self.assertIn("پورت 80 باید از اینترنت باز باشد", out)
            self.assertIn("NAT", out)

    def test_missing_status_is_http_not_a_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_status(tmp, None)
            self.assertIn("FOUND=0", out)
            self.assertIn("HTTPS=false", out)
            self.assertIn("فعلاً با HTTP", out)

    def test_show_info_uses_cert_status_for_scheme(self):
        funcs = "\n".join(self._extract(name) for name in (
            "is_ipv4", "example_domain", "config_string",
            "load_ip_cert_status", "print_ip_cert_status_lines",
            "print_access_box", "show_installed_info"))
        cases = [
            ({"ip": "203.0.113.8", "state": "valid", "https": True,
              "not_after": "2026-12-31T00:00:00Z", "last_error_fa": "",
              "next_retry_at": ""},
             "https://203.0.113.8:44077/0123456789abcdef/ui/"),
            ({"ip": "192.168.1.5", "state": "failed", "https": False,
              "not_after": "", "last_error_fa": "پورت 80 بسته است",
              "next_retry_at": ""},
             "http://203.0.113.9:44077/0123456789abcdef/ui/"),
        ]
        for status, url in cases:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                (base / "config.json").write_text(json.dumps({
                    "server": {"web_port": 44077,
                               "admin_username": "admin"},
                    "tls": {"domain": "", "ip_mode": True,
                            "auto_cert": True},
                }), encoding="utf-8")
                status_file = base / "ip-cert-status.json"
                status_file.write_text(
                    json.dumps(status, ensure_ascii=False),
                    encoding="utf-8")
                script = (
                    "info() { printf '%s\\n' \"$*\"; }\n"
                    "warn() { printf '%s\\n' \"$*\" >&2; }\n"
                    "die() { printf 'DIE %s\\n' \"$*\" >&2; exit 1; }\n"
                    "id() { echo 0; }\n"
                    "detect_public_ip() { echo 203.0.113.9; }\n"
                    "admin_path_from_journal() { echo 0123456789abcdef; }\n"
                    'SERVICE_NAME="rmd-panel"\n'
                    f'INSTALL_DIR="{base}"\n'
                    f'IP_CERT_STATUS_FILE="{status_file}"\n'
                    + funcs + "\nshow_installed_info\n")
                resp = subprocess.run(["bash", "-c", script],
                                      capture_output=True, text=True,
                                      timeout=30)
                self.assertEqual(resp.returncode, 0,
                                 resp.stdout + resp.stderr)
                self.assertIn(url, resp.stdout)
                self.assertIn("گواهی IP", resp.stdout)
                if status["https"]:
                    self.assertIn("معتبر تا", resp.stdout)
                else:
                    self.assertIn("ناموفق بود: پورت 80 بسته است",
                                  resp.stdout)
                    self.assertNotIn("192.168.1.5", resp.stdout)

    def test_pending_is_polled_until_valid(self):
        pending = {"ip": "203.0.113.8", "state": "pending",
                   "https": False, "not_after": "", "last_error_fa": "",
                   "next_retry_at": ""}
        valid = dict(pending, state="valid", https=True,
                     not_after="2026-12-31T00:00:00Z")
        with tempfile.TemporaryDirectory() as tmp:
            out = self._run_status(tmp, pending, transition_to=valid)
            self.assertIn("STATE=valid HTTPS=true", out)


if __name__ == "__main__":
    unittest.main()
