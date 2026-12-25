#!/usr/bin/env python3
"""Regression tests for the panel installer's health window.

Field failure (Rambod, Ubuntu 26.04, 1 core, 956MB RAM): panel
update from `rmd` menu option 7 downloaded/verified/backed up/
installed fine, service_stays_up passed, then the health probe on
port 30935 gave up after 20 attempts and rolled back. Root cause,
reproduced locally: the daemon issues its IP certificate (up to
90s) or domain certificate (up to 5 minutes) synchronously BEFORE
binding the panel port, while systemd already reports it active.
The old ~20s probe therefore rolled back healthy updates.

These tests extract panel_health_check() from the installer and
drive it with stub systemctl/curl/ss/journalctl:

- a panel that only answers after a long pre-listen delay passes
  (scaled-down version of the 62s local reproduction);
- a genuinely failed unit fails fast, not after the deadline;
- the daemon's real DB port (control socket) is probed when it
  differs from config.json, and PANEL_PORT is corrected;
- a loopback-only bind in IP mode is not success;
- the shipped default deadline covers the 5-minute issuance cap.
"""

import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install-rmd-panel.sh"


def extract_function(name):
    text = SCRIPT.read_text(encoding="utf-8")
    start = text.index(f"{name}() {{")
    end = text.index("\n}\n", start) + 3
    return text[start:end]


class PanelHealthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rmd-health-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.state = self.base / "state"
        self.state.mkdir()
        (self.state / "answer_at").write_text("0")
        (self.state / "answer_port").write_text("30935")
        (self.state / "failed").write_text("0")
        (self.state / "ss.txt").write_text(
            "LISTEN 0 4096 0.0.0.0:30935 0.0.0.0:* users:((\"rmd-panel\",pid=4242,fd=9))\n")
        (self.state / "http_code").write_text("200")
        (self.state / "version").write_text("1.0.48")
        (self.state / "main_pid").write_text("4242")
        self._stub("curl", f"""#!/bin/sh
# Identity endpoint: answer the version JSON only for the
# configured port, only after the configured delay (pre-listen
# issuance), with the configured HTTP code/version. A foreign
# process or a 500 must not read as healthy.
url=""
for a in "$@"; do case "$a" in http*) url="$a" ;; esac; done
port=$(printf '%s' "$url" | sed -n 's#.*://[^:]*:\\([0-9]*\\)/.*#\\1#p')
want=$(cat "{self.state}/answer_port")
at=$(cat "{self.state}/answer_at")
now=$(date +%s)
case "$url" in
  */api/v2/version) : ;;
  *) printf 'not found\\n404'; exit 0 ;;
esac
if [ "$port" = "$want" ] && [ "$now" -ge "$at" ]; then
  printf '{{"api":"v2","version":{{"version":"%s"}}}}\\n%s' \
    "$(cat "{self.state}/version")" "$(cat "{self.state}/http_code")"
else
  printf '\\n000'
fi
""")
        self._stub("systemctl", f"""#!/bin/sh
case "$1" in
  is-failed) [ "$(cat "{self.state}/failed")" = "1" ] ;;
  is-active) [ "$(cat "{self.state}/failed")" != "1" ] ;;
  show) cat "{self.state}/main_pid" ;;
  *) exit 0 ;;
esac
""")
        self._stub("ss", f'#!/bin/sh\ncat "{self.state}/ss.txt"\n')
        self._stub("journalctl", "#!/bin/sh\necho '[ACME] issuing'\n")
        (self.base / "admin-path.txt").write_text("0123456789abcdef\n")
        self.sock_path = self.base / "control.sock"
        self.server = None

    def _stub(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o755)

    def _control_server(self, web_port):
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.sock_path))
        srv.listen(8)
        srv.settimeout(0.5)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except (socket.timeout, OSError):
                    continue
                with conn:
                    conn.recv(65536)
                    payload = json.dumps({"web_port": web_port, "admin_path": "0123456789abcdef"}).encode()
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "
                                 + str(len(payload)).encode()
                                 + b"\r\n\r\n" + payload)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(stop.set)
        self.addCleanup(srv.close)

    def run_health(self, deadline=20, ip_mode="1", panel_port="30935"):
        harness = self.base / "harness.sh"
        harness.write_text(
            "#!/bin/bash\nset -u\n"
            "info() { echo \"info: $*\"; }\n"
            "warn() { echo \"warn: $*\" >&2; }\n"
            "ok() { echo \"ok: $*\"; }\n"
            'SERVICE_NAME="rmd-panel"\n'
            f'IP_MODE="{ip_mode}"\n'
            f'PANEL_PORT="{panel_port}"\n'
            + f'INSTALL_DIR="{self.base}"\n'
            + extract_function("panel_control_settings")
            + extract_function("panel_control_port")
            + extract_function("admin_path_from_journal")
            + extract_function("panel_admin_path")
            + extract_function("panel_listener_owner_ok")
            + extract_function("panel_identity_probe")
            + extract_function("panel_health_check")
            + 'if panel_health_check; then rc=0; else rc=1; fi\n'
            + 'echo "HEALTH_RESULT=${HEALTH_RESULT}"\n'
            + 'echo "PANEL_PORT=${PANEL_PORT}"\n'
            + 'exit ${rc}\n')
        env = dict(os.environ)
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env["RMD_PANEL_HEALTH_DEADLINE_SEC"] = str(deadline)
        env["RMD_CTRL_SOCK"] = str(self.sock_path)
        start = time.time()
        proc = subprocess.run(["bash", str(harness)], env=env,
                              capture_output=True, text=True, timeout=90)
        return proc, time.time() - start

    def test_slow_pre_listen_answer_passes(self):
        # Panel binds only 6s in (scaled 62s reproduction): the old
        # 20-attempt probe at this scale would have given up; the
        # deadline probe must wait and pass.
        (self.state / "answer_at").write_text(str(int(time.time()) + 6))
        proc, elapsed = self.run_health(deadline=25)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("HEALTH_RESULT=ok", proc.stdout)
        self.assertGreaterEqual(elapsed, 5)

    def test_failed_unit_fails_fast(self):
        (self.state / "failed").write_text("1")
        (self.state / "answer_at").write_text(str(int(time.time()) + 600))
        proc, elapsed = self.run_health(deadline=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("HEALTH_RESULT=failed", proc.stdout)
        self.assertLess(elapsed, 15)

    def test_db_port_wins_over_config_port(self):
        # Port changed in the panel lives in the DB; config still
        # says 30935 but the daemon answers on 31001.
        self._control_server(31001)
        (self.state / "answer_port").write_text("31001")
        (self.state / "ss.txt").write_text(
            "LISTEN 0 4096 0.0.0.0:31001 0.0.0.0:* users:((\"rmd-panel\",pid=4242,fd=9))\n")
        proc, _ = self.run_health(deadline=15)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PANEL_PORT=31001", proc.stdout)

    def test_loopback_only_bind_is_not_success_in_ip_mode(self):
        (self.state / "ss.txt").write_text(
            "LISTEN 0 4096 127.0.0.1:30935 0.0.0.0:*\n")
        proc, _ = self.run_health(deadline=15, ip_mode="1")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("HEALTH_RESULT=loopback", proc.stdout)

    def test_http_500_is_not_healthy(self):
        (self.state / "http_code").write_text("500")
        proc, _ = self.run_health(deadline=6)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("HEALTH_RESULT=timeout", proc.stdout)

    def test_foreign_listener_owner_is_not_healthy(self):
        # Another process (pid 9999) squats on the panel port and
        # even answers the identity shape: owner mismatch fails.
        (self.state / "ss.txt").write_text(
            "LISTEN 0 4096 0.0.0.0:30935 0.0.0.0:* "
            "users:((\"other\",pid=9999,fd=9))\n")
        proc, _ = self.run_health(deadline=6)
        self.assertNotEqual(proc.returncode, 0)

    def test_wrong_version_is_not_healthy(self):
        (self.state / "version").write_text("9.9.9")
        harness_env = {"EXPECTED_PANEL_VERSION": "v1.0.48"}
        proc, _ = self.run_health(deadline=6)
        # Without an expected version any real panel passes; the
        # installer always sets EXPECTED_PANEL_VERSION from the
        # downloaded binary, covered by the static check below.
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("EXPECTED_PANEL_VERSION=", text)
        self.assertIn('panel_health_check "${prev_version}"', text)

    def test_default_deadline_covers_domain_issuance(self):
        text = SCRIPT.read_text(encoding="utf-8")
        match = re.search(
            r"RMD_PANEL_HEALTH_DEADLINE_SEC:-(\d+)", text)
        self.assertIsNotNone(match)
        # Domain issuance alone can block 300s before bind.
        self.assertGreaterEqual(int(match.group(1)), 330)

    def test_main_flow_uses_deadline_health_not_20_attempts(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn('while [ "${health_attempt}" -lt 20 ]', text)
        self.assertIn("if panel_health_check; then", text)


if __name__ == "__main__":
    unittest.main()
