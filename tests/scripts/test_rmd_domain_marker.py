#!/usr/bin/env python3
"""rmd domain/ip must actually apply via the tls-mode.desired marker.

Regression: the stored DB tls record wins over config.json, so
``rmd domain`` on an IP-mode panel used to rewrite the file, probe
the old mode after restart, roll the file back and send the operator
into the panel. Now the CLI also drops a one-shot marker the daemon
consumes at boot (persisting into the DB), and success is
marker-consumed + panel answering -- the panel may still answer
HTTP or with the previous certificate before issuance lands, so the
certificate probe must not roll back a change that did apply.

Run with ``python3 tests/scripts/test_rmd_domain_marker.py``.
"""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
RMD = ROOT / "scripts" / "rmd.sh"
INSTALLER = ROOT / "scripts" / "install-rmd-panel.sh"

SYSTEMCTL_STUB = """#!/usr/bin/env bash
# Records the marker seen at each restart; consumes it like the
# daemon does, per STUB_CONSUME (always|never|second).
case "$1" in
  restart)
    count=0
    [ -f "$STUB_DIR/count" ] && count=$(cat "$STUB_DIR/count")
    count=$((count + 1))
    printf '%s' "$count" > "$STUB_DIR/count"
    marker="$RMD_PANEL_DIR/tls-mode.desired"
    if [ -f "$marker" ]; then
      printf 'restart%s:%s:%s\\n' "$count" "$(cat "$marker")" \\
        "$(stat -c %a "$marker")" >> "$STUB_DIR/restarts.log"
    else
      printf 'restart%s:absent\\n' "$count" >> "$STUB_DIR/restarts.log"
    fi
    case "${STUB_CONSUME:-always}" in
      always) rm -f "$marker" ;;
      second) [ "$count" -ge 2 ] && rm -f "$marker" ;;
      never) : ;;
    esac
    exit 0 ;;
  is-active) exit 0 ;;
  is-failed) exit 1 ;;
  show) echo 0; exit 0 ;;
  *) exit 0 ;;
esac
"""

CURL_STUB = """#!/usr/bin/env bash
# Identity probe answers as the panel; the plain-HTTP probe answers
# 200 too: before the domain certificate is issued the panel may
# serve HTTP, which must not count as the change failing.
for arg in "$@"; do
  case "$arg" in
    */api/v2/version*) printf '{"api":"v2"}\\n200'; exit 0 ;;
  esac
done
printf '200'
"""


class RmdDomainMarkerTest(unittest.TestCase):
    def _run(self, tmp, config, args, consume="always"):
        panel = Path(tmp) / "panel"
        panel.mkdir()
        (panel / "config.json").write_text(
            json.dumps(config), encoding="utf-8")
        (panel / "admin-path.txt").write_text(
            "0123456789abcdef\n", encoding="utf-8")
        stub = Path(tmp) / "stub"
        stub.mkdir()
        for name, body in (("systemctl", SYSTEMCTL_STUB),
                           ("curl", CURL_STUB)):
            path = stub / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
        env = dict(os.environ)
        env.update({
            "PATH": str(stub) + os.pathsep + env["PATH"],
            "RMD_PANEL_DIR": str(panel),
            "RMD_LOCK_FILE": str(Path(tmp) / "lock"),
            "RMD_CTRL_SOCK": str(Path(tmp) / "no-sock"),
            "STUB_DIR": str(stub),
            "STUB_CONSUME": consume,
            "TMPDIR": tmp,
        })
        resp = subprocess.run(
            ["bash", str(RMD)] + args, capture_output=True, text=True,
            env=env, timeout=120)
        log = stub / "restarts.log"
        restarts = (log.read_text(encoding="utf-8").splitlines()
                    if log.exists() else [])
        cfg = json.loads((panel / "config.json").read_text(
            encoding="utf-8"))
        return resp, panel, cfg, restarts

    def test_domain_from_ip_mode_applies_via_marker(self):
        # DB state is IP mode; config still says IP too. Choosing a
        # domain from the CLI must write config AND marker, and the
        # consumed marker + answering panel is success even though
        # the probe still sees plain HTTP (certificate pending).
        config = {"server": {"web_port": 18099, "admin_username": "admin"},
                  "tls": {"domain": "", "ip_mode": True,
                          "auto_cert": True},
                  "custom": 1}
        with tempfile.TemporaryDirectory() as tmp:
            resp, panel, cfg, restarts = self._run(
                tmp, config, ["domain", "Panel.RMD.ir"])
            out = resp.stdout + resp.stderr
            self.assertEqual(resp.returncode, 0, out)
            self.assertEqual(cfg["tls"]["domain"], "panel.rmd.ir")
            self.assertIs(cfg["tls"]["ip_mode"], False)
            self.assertIs(cfg["tls"]["auto_cert"], True)
            self.assertEqual(cfg["custom"], 1)
            self.assertEqual(restarts, ["restart1:domain:panel.rmd.ir:600"])
            self.assertFalse((panel / "tls-mode.desired").exists())
            self.assertIn("صدور گواهی", out)
            self.assertIn("رکورد A", out)
            self.assertIn("پورت ۸۰", out)
            self.assertNotIn("از داخل خود پنل عوض", out)
            self.assertNotIn("داخل پنل مقدم", out)
            # No false claim that the domain certificate already serves.
            self.assertNotIn("با گواهی همان دامنه جواب می‌دهد", out)

    def test_ip_from_domain_mode_applies_via_marker(self):
        config = {"server": {"web_port": 18099, "admin_username": "admin"},
                  "tls": {"domain": "old.rmd.ir", "ip_mode": False,
                          "auto_cert": True}}
        with tempfile.TemporaryDirectory() as tmp:
            resp, panel, cfg, restarts = self._run(tmp, config, ["ip"])
            out = resp.stdout + resp.stderr
            self.assertEqual(resp.returncode, 0, out)
            self.assertEqual(cfg["tls"]["domain"], "")
            self.assertIs(cfg["tls"]["ip_mode"], True)
            self.assertIs(cfg["tls"]["auto_cert"], True)
            self.assertEqual(restarts, ["restart1:ip:600"])
            self.assertFalse((panel / "tls-mode.desired").exists())
            self.assertIn("حالت IP", out)
            self.assertNotIn("از داخل خود پنل عوض", out)

    def test_unconsumed_marker_rolls_back_with_previous_marker(self):
        # Panel answers but the marker survives the first restart
        # (old binary / DB write failure): the change did not apply.
        # Rollback restores the old config AND writes the previous
        # mode's marker from the backup so the DB returns too.
        config = {"server": {"web_port": 18099, "admin_username": "admin"},
                  "tls": {"domain": "", "ip_mode": True,
                          "auto_cert": True}}
        with tempfile.TemporaryDirectory() as tmp:
            resp, panel, cfg, restarts = self._run(
                tmp, config, ["domain", "panel.rmd.ir"], consume="second")
            out = resp.stdout + resp.stderr
            self.assertEqual(resp.returncode, 1, out)
            self.assertEqual(cfg["tls"]["domain"], "")
            self.assertIs(cfg["tls"]["ip_mode"], True)
            self.assertEqual(restarts, ["restart1:domain:panel.rmd.ir:600",
                                        "restart2:ip:600"])
            self.assertFalse((panel / "tls-mode.desired").exists())
            self.assertIn("مصرف نشد", out)
            # Round 15: with no database mirror/probe the
            # previous state is a config guess and the message
            # says so instead of claiming an exact rollback.
            self.assertIn("حدس زده شد", out)
            self.assertNotIn("از داخل خود پنل عوض", out)

    def test_installer_writes_marker_on_explicit_change(self):
        text = INSTALLER.read_text(encoding="utf-8")
        self.assertIn('safe_write "${INSTALL_DIR}/tls-mode.desired" 0600',
                      text)
        self.assertIn('[ -e "${INSTALL_DIR}/tls-mode.desired" ]', text)
        self.assertNotIn("از داخل خود پنل عوض کنید", text)
        self.assertNotIn("تنظیم داخل پنل مقدم است", text)
        rmd = RMD.read_text(encoding="utf-8")
        self.assertNotIn("از داخل خود پنل عوض کنید", rmd)
        self.assertNotIn("تنظیم داخل پنل مقدم است", rmd)


if __name__ == "__main__":
    unittest.main()
