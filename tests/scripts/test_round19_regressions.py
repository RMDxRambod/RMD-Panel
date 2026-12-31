#!/usr/bin/env python3
"""Round 19 regressions: install/node audit.

1. rotate killed by timeout/OOM/signal after the panel commit
   must not restore the snapshot's revoked token; a definite
   failure (exit 1, incl. ErrRotationRestoreFailed) still does.
2. node rollback restores/re-pins binary.sha256 with the binary.
3. panel default-node port preflight + legacy check before any
   change; health includes DNS/SNI or warns explicitly;
   --with-node / node-off are a separate topology.
4. node preflight: game port 0 = default (not disabled), and a
   custom DoT/DoH cert pair without openssl still binds.
5. gateway add-connection rollback success only when proven.
Lorena's install command stays byte-identical.
"""
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_rmd_node_installer import (  # noqa: E402
    CODE2, IP1, PANEL_B, InstallerTestCase, write)

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"


def read(name):
    return (SCRIPTS / name).read_text(encoding="utf-8")


def extract_function(text, name):
    start = text.index(f"\n{name}() {{") + 1
    end = text.index("\n}\n", start) + 3
    return text[start:end]


def bash(script, timeout=30, env=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run(["/bin/bash", "-c", script],
                          capture_output=True, text=True,
                          timeout=timeout, env=full)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RotateKilledTest(InstallerTestCase):
    def _killed_binary(self, tail):
        # Rotate replaces the credential (panel already
        # committed), then dies the way timeout/OOM kills it.
        write(self.srv.fake_binary, f"""#!/bin/sh
if [ "$1" = "node" ] && [ "$2" = "rotate-credential" ]; then
  shift 2
  config=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -config) config="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  inst=$(dirname "$config")
  for cred_file in "$inst"/data/panels/*/node-credential.json; do
    [ -f "$cred_file" ] || continue
    sed -i 's/"credential":"[^"]*"/"credential":"fake-new-credential-killed"/' "$cred_file"
  done
  {tail}
fi
echo "rmd-node fake 1.0.0"
""")

    def _credential(self):
        path = (self.srv.root / "opt/rmd-node-node1/data/panels/node1"
                "/node-credential.json")
        return json.loads(path.read_text(encoding="utf-8"))["credential"]

    def test_rotate_oom_killed_keeps_current_data(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        old_cred = self._credential()
        self._killed_binary("kill -9 $$")
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        out = resp.stdout + resp.stderr
        self.assertEqual(resp.returncode, 0, out)
        self.assertIn("نامشخص", out)
        self.assertIn("اسنپ‌شات توکن قبلی برگردانده نشد", out)
        self.assertNotIn("همان توکن قبلی نگه داشته شد", out)
        # The committed new token survived; the snapshot's old
        # (revoked) token was not resurrected.
        self.assertEqual(self._credential(), "fake-new-credential-killed")
        self.assertNotEqual(self._credential(), old_cred)
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))

    def test_rotate_timeout_keeps_current_data(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        self._killed_binary("exit 124")
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        out = resp.stdout + resp.stderr
        self.assertEqual(resp.returncode, 0, out)
        self.assertIn("نامشخص", out)
        self.assertEqual(self._credential(), "fake-new-credential-killed")
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))

    def test_rotate_definite_failure_still_restores_snapshot(self):
        # Exit 1 is the definite-failure shape, including
        # ErrRotationRestoreFailed (panel aborted, snapshot token
        # is the valid one): full snapshot rollback stays.
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        old_cred = self._credential()
        write(self.srv.state / "rotate-fail", "1\n", 0o644)
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual(self._credential(), old_cred)
        text = read("install-rmd-node.sh")
        self.assertIn("ErrRotationRestoreFailed", text)
        self.assertIn("124|12[89]", text)


class PinRollbackTest(InstallerTestCase):
    def test_rollback_restores_binary_pin(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-node1"
        etc = self.srv.root / "etc/rmd-node-node1"
        old_binary = (inst / "bin/rmd-node").read_bytes()
        self.assertEqual(
            (etc / "binary.sha256").read_text().strip(), sha(old_binary))
        write(self.srv.fake_binary,
              self.srv.fake_binary.read_text(encoding="utf-8")
              + "# newer release\n")
        new_sha = sha(self.srv.fake_binary.read_bytes())
        self.srv.fail_daemon_reload(always=True)
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual((inst / "bin/rmd-node").read_bytes(), old_binary)
        pin = (etc / "binary.sha256").read_text().strip()
        self.assertEqual(pin, sha(old_binary))
        self.assertNotEqual(pin, new_sha)

    def test_rollback_removes_pin_that_was_absent(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        etc = self.srv.root / "etc/rmd-node-node1"
        (etc / "binary.sha256").unlink()
        write(self.srv.fake_binary,
              self.srv.fake_binary.read_text(encoding="utf-8")
              + "# newer release\n")
        self.srv.fail_daemon_reload(always=True)
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse((etc / "binary.sha256").exists())

    def test_pin_snapshot_and_legacy_repin_wired(self):
        text = read("install-rmd-node.sh")
        self.assertIn('snapshot_backup_file "${snap}" binary-sha256', text)
        self.assertIn('"${backup_dir}/binary-sha256.prev"', text)
        # Legacy backups without a pin record re-pin to the
        # verified restored binary.
        self.assertIn("printf '%s\\n' \"${_bin_want}\"", text)


class PanelNodePreflightHealthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rmd-panel19-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.state = self.base / "state"
        self.state.mkdir()
        self.install_dir = self.base / "rmd-panel"
        self.install_dir.mkdir()
        (self.state / "ss.txt").write_text("")
        (self.state / "legacy").write_text("0")
        (self.state / "panel_active").write_text("0")
        write(self.bin / "systemctl", f"""#!/bin/sh
case "$*" in
  *whiteprivatedns*) [ "$(cat "{self.state}/legacy")" = "1" ] ;;
  *MainPID*) echo 4242 ;;
  *is-active*) [ "$(cat "{self.state}/panel_active")" = "1" ] ;;
  *) exit 0 ;;
esac
""")
        write(self.bin / "ss", f'#!/bin/sh\ncat "{self.state}/ss.txt"\n')
        self.sock_path = self.base / "control.sock"
        self._server = None

    def _control_server(self, enabled, running):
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
                    payload = json.dumps({
                        "web_port": 30935,
                        "admin_path": "0123456789abcdef",
                        "default_node_enabled": enabled,
                        "default_node_running": running,
                    }).encode()
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "
                                 + str(len(payload)).encode()
                                 + b"\r\n\r\n" + payload)

        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(stop.set)
        self.addCleanup(srv.close)

    def run_fn(self, call, with_node="0", with_node_given="0",
               dry_run="0"):
        text = read("install-rmd-panel.sh")
        fns = "\n".join(extract_function(text, name) for name in (
            "panel_control_default_node", "panel_default_node_state",
            "panel_default_node_ports", "panel_node_listeners",
            "panel_node_preflight", "panel_default_node_health"))
        script = (
            "info() { echo \"info: $*\"; }\n"
            "ok() { echo \"ok: $*\"; }\n"
            "warn() { echo \"warn: $*\" >&2; }\n"
            "die() { echo \"die: $*\" >&2; exit 1; }\n"
            'SERVICE_NAME="rmd-panel"\n'
            f'INSTALL_DIR="{self.install_dir}"\n'
            f'WITH_NODE="{with_node}"\n'
            f'WITH_NODE_GIVEN="{with_node_given}"\n'
            f'DRY_RUN="{dry_run}"\n'
            + fns + "\n" + call + "\n")
        env = {"PATH": f"{self.bin}:{os.environ['PATH']}",
               "RMD_CTRL_SOCK": str(self.sock_path),
               "RMD_PANEL_NODE_HEALTH_ATTEMPTS": "1"}
        return bash(script, env=env)

    def test_foreign_listener_stops_preflight(self):
        (self.state / "ss.txt").write_text(
            'tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* '
            'users:(("nginx",pid=777,fd=6))\n')
        resp = self.run_fn("panel_node_preflight")
        self.assertNotEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("443", resp.stderr)
        self.assertIn("nginx", resp.stderr)
        self.assertIn("قبل از هر تغییری", resp.stderr)
        self.assertIn("--with-node", resp.stderr)

    def test_dry_run_warns_instead_of_dying(self):
        (self.state / "ss.txt").write_text(
            'tcp LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* '
            'users:(("nginx",pid=777,fd=6))\n')
        resp = self.run_fn("panel_node_preflight", dry_run="1")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("نصب واقعی قبل از هر تغییری متوقف می‌شود",
                      resp.stderr)

    def test_with_node_skips_port_claim(self):
        (self.state / "ss.txt").write_text(
            'tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* '
            'users:(("rmd-node",pid=888,fd=6))\n'
            'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* '
            'users:(("rmd-node",pid=888,fd=7))\n')
        resp = self.run_fn("panel_node_preflight",
                           with_node="1", with_node_given="1")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("خاموش", resp.stdout)

    def test_node_off_in_config_skips_port_claim(self):
        (self.install_dir / "config.json").write_text(json.dumps({
            "dns": {"enabled": False},
            "sniproxy": {"enabled": False}}))
        (self.state / "ss.txt").write_text(
            'tcp LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* '
            'users:(("nginx",pid=777,fd=6))\n')
        resp = self.run_fn("panel_node_preflight")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)

    def test_legacy_service_dies_in_preflight_even_with_node(self):
        (self.state / "legacy").write_text("1")
        resp = self.run_fn("panel_node_preflight",
                           with_node="1", with_node_given="1")
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("whiteprivatedns", resp.stderr)
        self.assertIn("چیزی تغییر نکرد", resp.stderr)

    def test_own_listeners_and_resolved_stub_pass(self):
        (self.state / "panel_active").write_text("1")
        (self.state / "ss.txt").write_text(
            'udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* '
            'users:(("systemd-resolve",pid=222,fd=12))\n'
            'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* '
            'users:(("rmd-panel",pid=4242,fd=9))\n'
            'tcp LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* '
            'users:(("rmd-panel",pid=4242,fd=10))\n'
            'tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* '
            'users:(("rmd-panel",pid=4242,fd=11))\n')
        resp = self.run_fn("panel_node_preflight")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)

    def test_health_control_running_ok(self):
        self._control_server(True, True)
        resp = self.run_fn(
            "panel_default_node_health; echo \"rc=$? $NODE_HEALTH_RESULT\"")
        self.assertIn("rc=0 ok", resp.stdout, resp.stdout + resp.stderr)

    def test_health_enabled_not_running_fails_loudly(self):
        self._control_server(True, False)
        resp = self.run_fn(
            "panel_default_node_health; echo \"rc=$? $NODE_HEALTH_RESULT\"")
        self.assertIn("rc=1 failed", resp.stdout,
                      resp.stdout + resp.stderr)
        self.assertIn("DNS/SNI", resp.stderr)

    def test_health_off_is_separate_not_failure(self):
        self._control_server(False, False)
        resp = self.run_fn(
            "panel_default_node_health; echo \"rc=$? $NODE_HEALTH_RESULT\"",
            with_node="1", with_node_given="1")
        self.assertIn("rc=0 off", resp.stdout, resp.stdout + resp.stderr)

    def test_health_ss_fallback_ownership(self):
        (self.state / "ss.txt").write_text(
            'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* '
            'users:(("rmd-panel",pid=4242,fd=9))\n'
            'tcp LISTEN 0 4096 0.0.0.0:53 0.0.0.0:* '
            'users:(("rmd-panel",pid=4242,fd=10))\n'
            'tcp LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* '
            'users:(("rmd-panel",pid=4242,fd=11))\n'
            'tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* '
            'users:(("rmd-panel",pid=4242,fd=12))\n')
        resp = self.run_fn(
            "panel_default_node_health; echo \"rc=$? $NODE_HEALTH_RESULT\"")
        self.assertIn("rc=0 ok", resp.stdout, resp.stdout + resp.stderr)
        # Foreign owner on 443: web-only success must not pass.
        (self.state / "ss.txt").write_text(
            'tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* '
            'users:(("nginx",pid=777,fd=6))\n')
        resp = self.run_fn(
            "panel_default_node_health; echo \"rc=$? $NODE_HEALTH_RESULT\"")
        self.assertIn("rc=1 failed", resp.stdout,
                      resp.stdout + resp.stderr)

    def test_preflight_before_changes_and_health_wired(self):
        text = read("install-rmd-panel.sh")
        self.assertLess(text.index("\npanel_node_preflight\n"),
                        text.index("apt-get install"))
        self.assertLess(text.index("\npanel_node_preflight\n"),
                        text.index('safe_write "${INSTALL_DIR}/config.json"'))
        self.assertIn("if ! panel_default_node_health; then", text)
        self.assertIn("DEFAULT_NODE_HEALTH_WARN=1", text)


class NodePreflightPortsTest(InstallerTestCase):
    def test_game_port_zero_means_default_conflict_seen(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        cfg["game_chat_tls_port"] = 0
        (inst / "node.json").write_text(json.dumps(cfg), encoding="utf-8")
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:5223 0.0.0.0:* '
            'users:(("other",pid=777,fd=7))',
            'udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* '
            'users:(("systemd-resolve",pid=222,fd=12))',
        ])
        resp = self.srv.run(["preflight", "--name", "node1", "--ip", IP1])
        out = resp.stdout + resp.stderr
        self.assertEqual(resp.returncode, 2, out)
        self.assertIn("5223", out)

    def test_game_port_negative_is_disabled(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        cfg["game_chat_tls_port"] = -1
        (inst / "node.json").write_text(json.dumps(cfg), encoding="utf-8")
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:5223 0.0.0.0:* '
            'users:(("other",pid=777,fd=7))',
            'udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* '
            'users:(("systemd-resolve",pid=222,fd=12))',
        ])
        resp = self.srv.run(["preflight", "--name", "node1", "--ip", IP1])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)

    def test_custom_cert_without_openssl_still_binds_dot_doh(self):
        text = read("install-rmd-node.sh")
        fns = "\n".join(extract_function(text, name) for name in (
            "json_split", "preserved_config_values", "effective_ports",
            "preflight_dot_doh_will_run"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            inst = base / "opt/rmd-node-node1"
            (inst / "certs").mkdir(parents=True)
            write(inst / "certs/custom.crt", "cert\n", 0o644)
            write(inst / "certs/custom.key", "key\n", 0o600)
            (inst / "node.json").write_text(json.dumps({
                "game_chat_tls_port": 0,
                "tls": {"cert_file": "certs/custom.crt",
                        "key_file": "certs/custom.key",
                        "dot_port": 8853, "doh_port": 8843}}),
                encoding="utf-8")
            # PATH without openssl: only the tools the extracted
            # functions need.
            stub = base / "bin"
            stub.mkdir()
            for cmd in ("awk", "sed", "grep", "head", "tr", "cat"):
                target = subprocess.run(
                    ["bash", "-c", f"command -v {cmd}"],
                    capture_output=True, text=True).stdout.strip()
                if target:
                    (stub / cmd).symlink_to(target)
            script = (f'ROOT="{base}"\nNAME="node1"\n{fns}\n'
                      "effective_ports; echo\n"
                      "if preflight_dot_doh_will_run; then echo will-run; "
                      "else echo will-not-run; fi\n")
            resp = bash(script, env={"PATH": str(stub)})
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            ports = resp.stdout.splitlines()[0].split()
            # dot/doh custom, game_tls 0 -> default 5223.
            self.assertEqual(ports[3:6], ["8853", "8843", "5223"])
            self.assertIn("will-run", resp.stdout)
            # Custom pair gone and no default pair: DoT/DoH off.
            (inst / "certs/custom.key").unlink()
            resp = bash(script, env={"PATH": str(stub)})
            self.assertIn("will-not-run", resp.stdout)
            # Default pair present: binds even without openssl.
            write(inst / "certs/node.crt", "cert\n", 0o644)
            write(inst / "certs/node.key", "key\n", 0o600)
            resp = bash(script, env={"PATH": str(stub)})
            self.assertIn("will-run", resp.stdout)


class GatewayRollbackProofTest(InstallerTestCase):
    def test_add_failure_rollback_proven(self):
        self.assertEqual(
            self.install("gw1", IP1, mode="gateway").returncode, 0)
        self.srv.fail_next_start("rmd-node-gw1.service")
        resp = self.install("alpha", IP1, mode=None, panel=PANEL_B,
                            code=CODE2)
        out = resp.stdout + resp.stderr
        self.assertNotEqual(resp.returncode, 0, out)
        self.assertIn("به کانفیگ قبلی برگشت", out)
        self.assertIn("تأیید شد", out)
        self.assertEqual(
            [p["name"] for p in self.config("gw1")["panels"]], ["gw1"])
        self.assertTrue(self.srv.unit_active("rmd-node-gw1.service"))

    def test_rollback_helper_requires_proof(self):
        text = read("install-rmd-node.sh")
        fn = extract_function(text, "rollback_add_connection")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            backup = base / "backup"
            backup.mkdir()
            (backup / "node.json").write_text('{"panels":[]}\n')
            (backup / "manifest.prev").write_text("name=gw1\n")
            cfg = base / "node.json"
            manifest = base / "manifest"
            cfg.write_text('{"panels":[]}\n')
            manifest.write_text("name=gw1\n")
            harness = (
                'warn() { echo "warn: $*" >&2; }\n'
                'ok() { echo "ok: $*"; }\n'
                'restore_existing_backup() { return "${RESTORE_RC:-0}"; }\n'
                "scrub_backups_join_codes() { :; }\n"
                "load_panels() { :; }\n"
                'panel_index() { return "${ENTRY_RC:-1}"; }\n'
                'panel_url_of() { echo "https://panel-b.example.com"; }\n'
                "enable_or_warn() { :; }\n"
                'systemctl() { return "${RESTART_RC:-0}"; }\n'
                'service_stays_up() { return "${STAYS_RC:-0}"; }\n'
                'stop_verified() { return "${STOP_RC:-0}"; }\n'
                f'INST_CONFIG="{cfg}"\nINST_MANIFEST="{manifest}"\n'
                'INST_UNIT="rmd-node-gw1.service"\n'
                + fn + "\n"
                f'rollback_add_connection "{backup}" 1 0 alpha '
                f'"{base}/data-alpha" 0 0 ""; echo "rc=$?"\n')
            resp = bash(harness)
            self.assertIn("rc=0", resp.stdout, resp.stdout + resp.stderr)
            # Restore failure: no success claim.
            resp = bash(harness, env={"RESTORE_RC": "1"})
            self.assertIn("rc=1", resp.stdout, resp.stdout + resp.stderr)
            # Config did not come back byte-identical.
            cfg.write_text('{"panels":[{"name":"alpha"}]}\n')
            resp = bash(harness)
            self.assertIn("rc=1", resp.stdout, resp.stdout + resp.stderr)
            cfg.write_text('{"panels":[]}\n')
            # Entry still present for a new node.
            resp = bash(harness, env={"ENTRY_RC": "0"})
            self.assertIn("rc=1", resp.stdout, resp.stdout + resp.stderr)
            # Service did not stay up after rollback restart.
            resp = bash(harness, env={"STAYS_RC": "1"})
            self.assertIn("rc=1", resp.stdout, resp.stdout + resp.stderr)

    def test_txn_rollback_reports_unproven(self):
        text = read("install-rmd-node.sh")
        fn = extract_function(text, "txn_rollback_connection")
        self.assertIn("rollback_add_connection", fn)
        self.assertIn("تأیید نشد", fn)
        self.assertIn("return 1", fn)


class LorenaCommandTest(unittest.TestCase):
    def test_lorena_install_command_unchanged(self):
        self.assertIn(
            "curl -fsSL https://github.com/RMDxRambod/RMD-Panel/"
            "releases/latest/download/install-rmd-node.sh | "
            "sudo bash -s -- install", read("install-rmd-node.sh"))


if __name__ == "__main__":
    unittest.main()

class NodePortListTest(unittest.TestCase):
    def test_only_real_ports_with_reasons(self):
        src = (ROOT / "scripts/install-rmd-node.sh").read_text()
        self.assertIn('CORE_PORTS="53 80 443"', src)
        self.assertIn('EXTRA_PORTS="853 8443 5222 5223 2099 8393 3478 3479 3480 8080"', src)
        for label in ("853 (DoT)", "8443 (DoH)", "5222 (چت بازی XMPP)",
                      "5223 (چت بازی TLS)", "2099 (Riot RTM)",
                      "8393 (Riot patcher)", "--disable-extra-ports",
                      "فایروال نود باز شد"):
            self.assertIn(label, src)
        # Installer never opens firewall ports itself: the
        # binary's ensure-firewall does, with exact rules.
        self.assertNotIn("ufw allow", src)
        self.assertNotIn("firewall-cmd", src)
        self.assertIn("node ensure-firewall", src)
