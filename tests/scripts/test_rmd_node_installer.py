#!/usr/bin/env python3
"""RMD node installer: isolation on a shared server (fake root + mocks).

The installer must coexist with other panels, Sanaei/3x-ui and other nodes:
one-time join code only (no manual certificate/IP), auto IP/domain,
self-generated node key/certificate, outbound join with pending approval
(end-user service inactive until approval), read-only preflight/dry-run,
stop before any change or code consumption on a same-IP port conflict,
per-instance user/dir/unit/bind/limits, gateway mode with logical nodes
that bind nothing, and update/uninstall touching only the named instance.
Foreign files and foreign service calls are snapshotted and must be
untouched.

Everything runs against a fake root (RMD_NODE_ROOT) with stubbed
systemctl/ss/ip/useradd/journalctl on PATH, so no real path or service is
touched. Run with ``python3 tests/scripts/test_rmd_node_installer.py``.
"""

import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install-rmd-node.sh"

IP1 = "203.0.113.10"
IP2 = "203.0.113.11"
CODE = "RMD-JOIN-CODE-9876543210"
FAKE_CREDENTIAL = "fake-node-credential-do-not-print"

# Things that must never appear in the script or its output: the central
# panel address/name and any override for download/checksum/activation.
FORBIDDEN = [
    "RAMBOD PANEL",
    "پنل مستر",
    "پنل مرکزی",
    "--public-key",
    "--release-url",
    "--binary-file",
    "--sha256",
    "RMD_RELEASE",
    "RMD_SKIP",
    "--certificate",
    "--cert-file",
    "--key-file",
]
# Commands the installer must never run on a shared server.
FORBIDDEN_COMMANDS = [
    "iptables", "nft ", "nftables", "ufw ", "firewall-cmd",
    "sysctl", "docker prune", "docker rm", "docker stop",
    "killall", "pkill", "resolved.conf", "resolv.conf",
]


def write(path, content, mode=0o755):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


class FakeServer:
    """A fake root filesystem plus stub commands recording every call."""

    def __init__(self, tmp):
        self.base = Path(tmp)
        self.root = self.base / "root"
        self.state = self.base / "state"
        self.bin = self.base / "stub-bin"
        self.tmpdir = self.base / "tmp"
        for d in (self.root / "etc/systemd/system", self.root / "opt",
                  self.root / "run/systemd/system", self.state / "units",
                  self.state / "users", self.bin, self.tmpdir):
            d.mkdir(parents=True, exist_ok=True)
        # Foreign services sharing the server; their files must never move.
        write(self.root / "opt/other-panel/config.yml",
              "other-panel: untouched\n", 0o640)
        write(self.root / "etc/x-ui/config.json",
              '{"sanaei": "untouched"}\n', 0o640)
        write(self.root / "etc/nginx/nginx.conf",
              "worker_processes 1; # untouched\n", 0o644)
        write(self.root / "var/lib/docker/containers/abc/config.json",
              '{"docker": "untouched"}\n', 0o640)
        write(self.root / "etc/os-release",
              'ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04 LTS"\n',
              0o644)
        # Default host: two public IPs, other panel + x-ui + docker running,
        # their ports on IP2 / wildcard-free addresses, resolved stub local.
        self.set_ips([IP1, IP2])
        self.set_route(IP1)
        self.set_hostname("fakehost")
        self.set_units(["other-panel.service", "x-ui.service",
                        "docker.service", "nginx.service",
                        "systemd-resolved.service"])
        self.set_listeners([
            f'tcp LISTEN 0 4096 {IP2}:443 0.0.0.0:* users:(("xray",pid=111,fd=7))',
            f'tcp LISTEN 0 4096 {IP2}:80 0.0.0.0:* users:(("xray",pid=111,fd=8))',
            f'udp UNCONN 0 0 {IP2}:53 0.0.0.0:* users:(("xray",pid=111,fd=9))',
            'udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* users:(("systemd-resolve",pid=222,fd=12))',
            'tcp LISTEN 0 4096 127.0.0.1:8000 0.0.0.0:* users:(("other-panel",pid=333,fd=5))',
        ])
        self.fake_binary = self.base / "fake-rmd-node"
        write(self.fake_binary,
              '#!/bin/sh\necho "rmd-node fake 1.0.0"\n')
        self._stubs()

    # -- fixtures ---------------------------------------------------------
    def set_ips(self, ips):
        lines = "".join(
            f"2: eth0    inet {ip}/24 brd 203.0.113.255 scope global eth0\n"
            for ip in ips)
        write(self.state / "ips.txt", lines, 0o644)

    def set_route(self, ip):
        write(self.state / "route.txt",
              f"1.1.1.1 via 203.0.113.1 dev eth0 src {ip} uid 0\n", 0o644)

    def set_hostname(self, name):
        write(self.state / "hostname.txt", name + "\n", 0o644)

    def set_units(self, units):
        write(self.state / "units.txt",
              "".join(f"{u} loaded active running {u}\n" for u in units),
              0o644)

    def set_listeners(self, lines):
        write(self.state / "ss.txt", "\n".join(lines) + "\n", 0o644)

    def set_journal(self, text):
        write(self.state / "journal.txt", text, 0o644)

    def mark_unit_active(self, unit):
        write(self.state / "units" / f"{unit}.active", "active\n", 0o644)

    def fail_next_start(self, unit):
        write(self.state / f"fail-once-{unit}", "1\n", 0o644)

    def systemctl_log(self):
        log = self.state / "systemctl.log"
        return log.read_text(encoding="utf-8") if log.exists() else ""

    def clear_systemctl_log(self):
        log = self.state / "systemctl.log"
        if log.exists():
            log.unlink()

    # -- stubs ------------------------------------------------------------
    def _stubs(self):
        state = self.state
        write(self.bin / "systemctl", f"""#!/bin/sh
echo "systemctl $*" >> "{state}/systemctl.log"
cmd="$1"; shift
case "$cmd" in
  list-units) cat "{state}/units.txt" ;;
  is-active)
    quiet=0; unit=""
    for a in "$@"; do case "$a" in --quiet) quiet=1 ;; *) unit="$a" ;; esac; done
    if [ -f "{state}/units/$unit.active" ]; then
      [ "$quiet" = 0 ] && echo active; exit 0
    fi
    [ "$quiet" = 0 ] && echo inactive; exit 3 ;;
  is-failed) exit 1 ;;
  is-enabled)
    unit="$1"
    if [ -f "{state}/units/$unit.enabled" ]; then echo enabled; exit 0; fi
    echo disabled; exit 1 ;;
  enable) touch "{state}/units/$1.enabled" ;;
  disable) rm -f "{state}/units/$1.enabled" ;;
  start|restart)
    unit="$1"
    if [ -f "{state}/fail-once-$unit" ]; then
      rm -f "{state}/fail-once-$unit"
      rm -f "{state}/units/$unit.active"
      echo "Job for $unit failed" >&2; exit 1
    fi
    touch "{state}/units/$unit.active"
    # Simulate the node agent spending the one-time code outbound and
    # landing in pending approval: credential stored, serving=false.
    case "$unit" in
      rmd-node-*.service)
        inst=$(printf '%s' "$unit" | sed 's/^rmd-node-//; s/\\.service$//')
        env_file="{self.root}/etc/rmd-node-$inst/node.env"
        if [ -f "$env_file" ] && grep -q '^WPDNS_NODE_JOIN_CODE=.' "$env_file"; then
          mkdir -p "{self.root}/opt/rmd-node-$inst/data"
          printf '{{"node_id":"fake","credential":"{FAKE_CREDENTIAL}"}}\n' \
            > "{self.root}/opt/rmd-node-$inst/data/node-credential.json"
          printf '{{"state":"disabled","enabled":false,"serving":false,"joined":true}}\n' \
            > "{self.root}/opt/rmd-node-$inst/data/status.json"
        fi
        ;;
    esac ;;
  stop) rm -f "{state}/units/$1.active" ;;
  daemon-reload) : ;;
  *) : ;;
esac
exit 0
""")
        write(self.bin / "ss", f'#!/bin/sh\ncat "{state}/ss.txt"\n')
        write(self.bin / "ip", f'''#!/bin/sh
case "$*" in
  *route*) cat "{state}/route.txt" ;;
  *) cat "{state}/ips.txt" ;;
esac
''')
        write(self.bin / "hostname", f'#!/bin/sh\ncat "{state}/hostname.txt"\n')
        write(self.bin / "uname", '#!/bin/sh\necho x86_64\n')
        write(self.bin / "df", '#!/bin/sh\n'
              'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\n'
              'echo "/dev/sda1 50000000 10000000 40000000 20% /"\n')
        write(self.bin / "id", f"""#!/bin/sh
if [ "$1" = "-u" ]; then echo 0; exit 0; fi
if [ -f "{state}/users/$1" ]; then
  echo "uid=999($1) gid=999($1) groups=999($1)"; exit 0
fi
echo "id: '$1': no such user" >&2; exit 1
""")
        write(self.bin / "useradd", f"""#!/bin/sh
echo "useradd $*" >> "{state}/useradd.log"
for last; do :; done
touch "{state}/users/$last"
""")
        write(self.bin / "userdel", f"""#!/bin/sh
echo "userdel $*" >> "{state}/userdel.log"
rm -f "{state}/users/$1"
""")
        write(self.bin / "chown", '#!/bin/sh\nexit 0\n')
        write(self.bin / "journalctl", f'#!/bin/sh\ncat "{state}/journal.txt" 2>/dev/null || echo "no entries"\n')
        write(self.bin / "curl", '#!/bin/sh\necho "curl must not run in fake root" >&2\nexit 1\n')
        write(self.bin / "docker", '#!/bin/sh\necho "other-panel-app"\n')

    # -- running ----------------------------------------------------------
    def run(self, args, env_extra=None):
        env = dict(os.environ)
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env["RMD_NODE_ROOT"] = str(self.root)
        env["RMD_NODE_TEST_BINARY"] = str(self.fake_binary)
        env["RMD_NODE_HEALTH_STABLE"] = "1"
        env["RMD_NODE_JOIN_WAIT_SECONDS"] = "0"
        env["TMPDIR"] = str(self.tmpdir)
        env.pop("RMD_NODE_JOIN_CODE", None)
        env.pop("RMD_NODE_JOIN_TOKEN", None)
        env["RMD_PANEL_URL"] = "https://connect.example.com"
        env.update(env_extra or {})
        return subprocess.run(
            ["bash", str(SCRIPT)] + args,
            capture_output=True, text=True, env=env, timeout=60,
            stdin=subprocess.DEVNULL)

    def tree(self):
        return sorted(str(p.relative_to(self.root))
                      for p in self.root.rglob("*"))

    def snapshot(self):
        """Content+mode snapshot of the whole fake root."""
        result = {}
        for path in sorted(self.root.rglob("*")):
            rel = str(path.relative_to(self.root))
            if path.is_dir():
                result[rel] = ("dir", stat.S_IMODE(path.stat().st_mode))
            elif path.is_file():
                result[rel] = (
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                    stat.S_IMODE(path.stat().st_mode))
        return result

    def foreign_snapshot(self):
        snap = self.snapshot()
        prefixes = ("opt/other-panel", "etc/x-ui", "etc/nginx",
                    "var/lib/docker")
        return {k: v for k, v in snap.items()
                if any(k == p or k.startswith(p + "/") for p in prefixes)}

    def assert_only_own_service_calls(self, test, own_units):
        """systemctl log: read-only verbs, daemon-reload, or own units."""
        for line in self.systemctl_log().splitlines():
            test.assertTrue(line.startswith("systemctl "), line)
            parts = line.split()
            verb = parts[1] if len(parts) > 1 else ""
            if verb in ("list-units", "daemon-reload"):
                continue
            if verb in ("is-active", "is-failed", "is-enabled"):
                continue
            test.assertIn(verb, ("start", "restart", "stop", "enable",
                                 "disable"), line)
            test.assertTrue(
                any(unit in line for unit in own_units),
                f"foreign service call: {line}")
            for other in ("other-panel", "x-ui", "3x-ui", "sanaei",
                          "docker", "nginx", "systemd-resolved"):
                test.assertNotIn(other, line)


class InstallerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rmd-node-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.srv = FakeServer(self.tmp)

    def install(self, name="node1", ip=IP1, mode="standalone", extra=None,
                env_extra=None):
        args = ["install", "--name", name, "--mode", mode]
        if ip:
            args += ["--ip", ip]
        env = {"RMD_NODE_JOIN_CODE": CODE}
        env.update(env_extra or {})
        return self.srv.run(args + (extra or []), env)


class StaticSafetyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SCRIPT.read_text(encoding="utf-8")

    def test_no_master_leak_or_overrides(self):
        for needle in FORBIDDEN:
            self.assertNotIn(needle, self.text, needle)

    def test_no_dangerous_shared_server_commands(self):
        for needle in FORBIDDEN_COMMANDS:
            self.assertNotIn(needle, self.text, needle)

    def test_help_is_clean_and_explains_modes(self):
        resp = subprocess.run(["bash", str(SCRIPT), "--help"],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(resp.returncode, 0, resp.stderr)
        for needle in FORBIDDEN:
            self.assertNotIn(needle, resp.stdout, needle)
        self.assertIn("standalone", resp.stdout)
        self.assertIn("gateway", resp.stdout)
        self.assertIn("53", resp.stdout)
        self.assertIn("RMD_NODE_JOIN_CODE", resp.stdout)
        self.assertIn("--join-code-file", resp.stdout)
        self.assertIn("--dry-run", resp.stdout)
        self.assertIn("منتظر تأیید مدیر", resp.stdout)
        self.assertIn("سرویس کاربر نهایی", resp.stdout)

    def test_unknown_option_rejected(self):
        resp = subprocess.run(["bash", str(SCRIPT), "install", "--sha256", "0" * 64],
                              capture_output=True, text=True, timeout=30)
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("گزینهٔ ناشناخته", resp.stderr)


class PreflightTest(InstallerTestCase):
    def test_preflight_read_only_with_other_services(self):
        before = self.srv.snapshot()
        resp = self.srv.run(["preflight", "--ip", IP1])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("docker", out)
        self.assertIn("x-ui", out)
        self.assertIn("53", out)
        self.assertEqual(before, self.srv.snapshot(),
                         "preflight must not create or change any file")
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable", "kill"):
            self.assertNotIn(f"systemctl {verb}", log)

    def test_preflight_conflict_same_ip_reports_in_persian(self):
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("xray",pid=111,fd=7))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("named",pid=444,fd=9))',
        ])
        before = self.srv.snapshot()
        resp = self.srv.run(["preflight", "--ip", IP1])
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("تعارض پورت", out)
        self.assertIn("443", out)
        self.assertIn("xray", out)
        self.assertIn("دست‌نخورده", out)
        self.assertEqual(before, self.srv.snapshot())

    def test_wildcard_listener_conflicts_on_every_ip(self):
        self.srv.set_listeners([
            'tcp LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=555,fd=6))',
        ])
        resp = self.srv.run(["preflight", "--ip", IP1])
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        self.assertIn("nginx", resp.stdout + resp.stderr)

    def test_ip_not_on_host_rejected(self):
        resp = self.srv.run(["preflight", "--ip", "198.51.100.99"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("روی این سرور نیست", resp.stdout + resp.stderr)


class InstallTest(InstallerTestCase):
    def test_install_conflict_stops_before_any_change(self):
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("xray",pid=111,fd=7))',
        ])
        before = self.srv.snapshot()
        resp = self.install()
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        self.assertEqual(before, self.srv.snapshot(),
                         "conflicting install must not create/change files")
        self.assertFalse((self.srv.state / "users/rmd-node-node1").exists())
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable"):
            self.assertNotIn(f"systemctl {verb}", log)

    def test_standalone_install_isolated_instance(self):
        foreign_before = self.srv.foreign_snapshot()
        resp = self.install()
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertNotIn(CODE, out)
        self.assertNotIn(FAKE_CREDENTIAL, out)
        self.assertIn("منتظر تأیید مدیر در پنل", out)
        self.assertIn("سرویس کاربر نهایی فعال نیست", out)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["mode"], "dedicated")
        self.assertEqual(cfg["panel_url"], "https://connect.example.com")
        self.assertEqual(cfg["bind_ip"], IP1)
        self.assertEqual(cfg["public_ip"], IP1)
        self.assertEqual(cfg["dns_port"], 53)
        self.assertEqual(cfg["http_port"], 80)
        self.assertEqual(cfg["https_port"], 443)
        self.assertTrue(cfg["instance_id"].startswith("node-node1-"))
        self.assertEqual(cfg["tls"]["dot_port"], 853)
        self.assertEqual(stat.S_IMODE(os.stat(inst / "node.json").st_mode), 0o600)
        # Self-generated key/certificate; nothing was entered manually.
        key = inst / "certs/node.key"
        cert = inst / "certs/node.crt"
        self.assertIn("PRIVATE KEY", key.read_text(encoding="utf-8"))
        self.assertIn("CERTIFICATE", cert.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(cert).st_mode), 0o644)
        unit = (self.srv.root / "etc/systemd/system/rmd-node-node1.service"
                ).read_text(encoding="utf-8")
        self.assertIn("User=rmd-node-node1", unit)
        self.assertIn("ExecStart=/opt/rmd-node-node1/bin/rmd-node node "
                      "-config /opt/rmd-node-node1/node.json", unit)
        self.assertIn("MemoryMax=768M", unit)
        self.assertIn("CPUQuota=100%", unit)
        self.assertNotIn("0.0.0.0", unit)
        # Auto-update oneshot runs a root-owned helper, never the
        # staged/instance binary as root.
        update_unit = (self.srv.root /
                       "etc/systemd/system/rmd-node-node1-update.service"
                       ).read_text(encoding="utf-8")
        self.assertIn(
            "ExecStart=/bin/bash /etc/rmd-node-node1/apply-staged-update.sh",
            update_unit)
        self.assertNotIn("bin/rmd-node node apply-staged-update", update_unit)
        self.assertTrue((self.srv.root /
                         "etc/rmd-node-node1/apply-staged-update.sh").exists())
        env_file = self.srv.root / "etc/rmd-node-node1/node.env"
        self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
        # One-time code was spent outbound and scrubbed from env.
        self.assertNotIn(CODE, env_file.read_text(encoding="utf-8"))
        self.assertTrue((inst / "data/node-credential.json").exists())
        self.assertTrue((self.srv.state / "users/rmd-node-node1").exists())
        log = self.srv.systemctl_log()
        self.assertIn("systemctl restart rmd-node-node1.service", log)
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service", "rmd-node-node1-update.path"])
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())

    def test_two_instances_on_separate_ips(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        # node1 now listens on IP1; node2 goes on IP2 after xray moved off.
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("rmd-node",pid=901,fd=7))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("rmd-node",pid=901,fd=9))',
        ])
        write(self.srv.root / "proc/901/cgroup",
              "0::/system.slice/rmd-node-node1.service\n", 0o644)
        resp = self.install("node2", IP2)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg2 = json.loads((self.srv.root / "opt/rmd-node-node2/node.json"
                           ).read_text(encoding="utf-8"))
        self.assertEqual(cfg2["bind_ip"], IP2)
        self.assertTrue((self.srv.root /
                         "etc/systemd/system/rmd-node-node2.service").exists())

    def test_second_standalone_same_ip_refused_gateway_suggested(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        resp = self.install("node2", IP1)
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        self.assertIn("gateway", resp.stdout + resp.stderr)
        self.assertFalse((self.srv.root / "opt/rmd-node-node2").exists())

    def test_reinstall_idempotent_preserves_identity_cert_credential(self):
        self.assertEqual(self.install().returncode, 0)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        instance_id = cfg["instance_id"]
        cert_before = (inst / "certs/node.crt").read_bytes()
        key_before = (inst / "certs/node.key").read_bytes()
        credential_before = (inst / "data/node-credential.json").read_bytes()
        # Already joined: a fresh code is neither stored nor consumed.
        resp = self.srv.run(["join", "--name", "node1"],
                            {"RMD_NODE_JOIN_CODE": CODE})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertIn("منتظر تأیید مدیر", resp.stdout)
        self.assertNotIn(CODE, (self.srv.root / "etc/rmd-node-node1/node.env"
                                ).read_text(encoding="utf-8"))
        # Own listeners now present; reinstall must recognise them as own.
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("rmd-node",pid=901,fd=7))',
            f'tcp LISTEN 0 4096 {IP1}:80 0.0.0.0:* users:(("rmd-node",pid=901,fd=8))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("rmd-node",pid=901,fd=9))',
            f'tcp LISTEN 0 4096 {IP1}:53 0.0.0.0:* users:(("rmd-node",pid=901,fd=10))',
        ])
        write(self.srv.root / "proc/901/cgroup",
              "0::/system.slice/rmd-node-node1.service\n", 0o644)
        resp = self.install(env_extra={"RMD_NODE_JOIN_CODE": ""})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg2 = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg2["instance_id"], instance_id)
        self.assertEqual((inst / "certs/node.crt").read_bytes(), cert_before)
        self.assertEqual((inst / "certs/node.key").read_bytes(), key_before)
        self.assertEqual((inst / "data/node-credential.json").read_bytes(),
                         credential_before)

    def test_foreign_directory_refused_untouched(self):
        foreign = self.srv.root / "opt/rmd-node-node1"
        foreign.mkdir(parents=True)
        write(foreign / "important.txt", "do not touch\n", 0o644)
        resp = self.install()
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual((foreign / "important.txt").read_text(), "do not touch\n")

    def test_fresh_install_failure_rolls_back_only_itself(self):
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.install()
        self.assertNotEqual(resp.returncode, 0)
        self.assertFalse((self.srv.root / "opt/rmd-node-node1").exists())
        self.assertFalse((self.srv.root / "etc/rmd-node-node1").exists())
        self.assertFalse((self.srv.root /
                          "etc/systemd/system/rmd-node-node1.service").exists())
        self.assertFalse((self.srv.state / "users/rmd-node-node1").exists())
        log = self.srv.systemctl_log()
        for other in ("other-panel", "x-ui", "docker", "nginx"):
            self.assertNotIn(f"stop {other}", log)
            self.assertNotIn(f"restart {other}", log)

    def test_gateway_install_conflict_with_foreign_service(self):
        # 53/80/443 already taken by someone else on this IP and it is not
        # our gateway: stop before any change, touch nothing.
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("xray",pid=111,fd=7))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("xray",pid=111,fd=9))',
        ])
        before = self.srv.snapshot()
        resp = self.install("gw1", IP1, mode="gateway")
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        self.assertIn("تعارض پورت", resp.stdout + resp.stderr)
        self.assertEqual(before, self.srv.snapshot())
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable"):
            self.assertNotIn(f"systemctl {verb}", log)

    def test_extra_port_conflict_and_disable_option(self):
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:8443 0.0.0.0:* users:(("other",pid=777,fd=7))',
        ])
        resp = self.install()
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        self.assertIn("8443", resp.stdout + resp.stderr)
        resp = self.install(extra=["--disable-extra-ports"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg = json.loads((self.srv.root / "opt/rmd-node-node1/node.json"
                          ).read_text(encoding="utf-8"))
        self.assertNotIn("tls", cfg)
        self.assertEqual(cfg["game_chat_tls_port"], -1)
        self.assertEqual(cfg["game_chat_xmpp_port"], -1)
        self.assertEqual(cfg["dns_port"], 53)


class GatewayTest(InstallerTestCase):
    def setUp(self):
        super().setUp()
        resp = self.install("gw1", IP1, mode="gateway")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        # Gateway now owns 53/80/443 on IP1.
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("rmd-node",pid=901,fd=7))',
            f'tcp LISTEN 0 4096 {IP1}:80 0.0.0.0:* users:(("rmd-node",pid=901,fd=8))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("rmd-node",pid=901,fd=9))',
        ])
        write(self.srv.root / "proc/901/cgroup",
              "0::/system.slice/rmd-node-gw1.service\n", 0o644)
        self.srv.clear_systemctl_log()

    def join_logical(self, name):
        return self.srv.run(["join", "--gateway", "gw1", "--name", name],
                            {"RMD_NODE_JOIN_CODE": CODE})

    def test_logical_nodes_bind_nothing(self):
        for name in ("alpha", "beta"):
            resp = self.join_logical(name)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            self.assertNotIn(CODE, resp.stdout + resp.stderr)
            self.assertIn("منتظر تأیید مدیر در پنل", resp.stdout)
            self.assertIn("سرویس کاربر نهایی", resp.stdout)
            node_dir = self.srv.root / f"opt/rmd-node-gw1/nodes/{name}"
            manifest = (node_dir / ".rmd-node-logical").read_text(
                encoding="utf-8")
            self.assertIn("join_state=pending-approval", manifest)
            # Logical nodes have no separate code/env/bind/process.
            self.assertFalse((node_dir / "node.env").exists())
            for path in node_dir.rglob("*"):
                if path.is_file():
                    self.assertNotIn(CODE, path.read_text(encoding="utf-8"))
        # No extra unit, no restart of the gateway or anything else.
        units = sorted(p.name for p in
                       (self.srv.root / "etc/systemd/system").glob("*.service"))
        self.assertEqual(units, ["rmd-node-gw1-update.service",
                                 "rmd-node-gw1.service"])
        self.assertTrue((self.srv.root / "etc/systemd/system"
                         / "rmd-node-gw1-update.path").exists())
        log = self.srv.systemctl_log()
        self.assertNotIn("restart", log)
        self.assertNotIn("stop", log)

    def test_logical_status_and_list(self):
        self.assertEqual(self.join_logical("alpha").returncode, 0)
        resp = self.srv.run(["status", "--gateway", "gw1", "--name", "alpha"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("نود منطقی", resp.stdout)
        self.assertIn("pending approval", resp.stdout)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        resp = self.srv.run(["status", "--name", "gw1"])
        self.assertIn("alpha", resp.stdout)
        resp = self.srv.run(["list"])
        self.assertIn("gw1", resp.stdout)
        self.assertIn("alpha", resp.stdout)
        self.assertIn("pending-approval", resp.stdout)

    def test_install_prompts_node_name(self):
        # No --name: installer asks for the node name on the terminal
        # and installs under exactly that name.
        import pty, select
        env = dict(os.environ)
        env["PATH"] = f"{self.srv.bin}:{env['PATH']}"
        env["RMD_NODE_ROOT"] = str(self.srv.root)
        env["RMD_NODE_TEST_BINARY"] = str(self.srv.fake_binary)
        env["RMD_NODE_HEALTH_STABLE"] = "1"
        env["RMD_NODE_JOIN_WAIT_SECONDS"] = "0"
        env["TMPDIR"] = str(self.srv.tmpdir)
        env["RMD_PANEL_URL"] = "https://connect.example.com"
        env["RMD_NODE_JOIN_CODE"] = CODE
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            ["bash", str(SCRIPT), "install", "--ip", IP2],
            stdin=slave, stdout=slave, stderr=slave, env=env,
            close_fds=True)
        os.close(slave)
        os.write(master, b"alpha-node\n")
        out = b""
        while True:
            r, _, _ = select.select([master], [], [], 30)
            if not r:
                proc.kill(); self.fail("installer prompt timed out")
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            if proc.poll() is not None:
                # drain
                try:
                    while True:
                        chunk = os.read(master, 4096)
                        if not chunk: break
                        out += chunk
                except OSError:
                    pass
                break
        proc.wait(timeout=30)
        os.close(master)
        text = out.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 0, text)
        self.assertIn("اسم نود را وارد کنید", text)
        self.assertTrue((self.srv.root / "opt/rmd-node-alpha-node").exists(), text)
        # With --name given, it must not ask again.
        self.srv.set_listeners([])
        resp = self.srv.run(["install", "--name", "alpha-node", "--ip", IP2],
                            {"RMD_NODE_JOIN_CODE": CODE})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn("اسم نود را وارد کنید", resp.stdout + resp.stderr)

    def test_usage_report_per_node(self):
        self.assertEqual(self.join_logical("alpha").returncode, 0)
        # The installed binary renders the report; the installer must
        # delegate to it for this gateway/logical node only.
        write(self.srv.root / "opt/rmd-node-gw1/bin/rmd-node",
              '#!/bin/sh\n'
              'echo "args:$*"\n'
              'echo "نام نود: alpha"\n'
              'echo "  وضعیت: آنلاین"\n'
              'echo "  مصرف امروز: 4 مگابایت"\n'
              'echo "  مصرف این ماه: 4 مگابایت"\n'
              'echo "  مصرف کل: 4 مگابایت"\n')
        resp = self.srv.run(["usage", "--gateway", "gw1", "--name", "alpha"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("node usage", resp.stdout)
        self.assertIn("-tenant alpha", resp.stdout)
        self.assertIn("مصرف امروز", resp.stdout)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        resp = self.srv.run(["usage", "--name", "gw1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn("-tenant", resp.stdout)

    def test_uninstall_logical_only_itself(self):
        self.assertEqual(self.join_logical("alpha").returncode, 0)
        self.assertEqual(self.join_logical("beta").returncode, 0)
        self.srv.clear_systemctl_log()
        resp = self.srv.run(["uninstall", "--gateway", "gw1",
                             "--name", "alpha", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse((self.srv.root / "opt/rmd-node-gw1/nodes/alpha").exists())
        self.assertTrue((self.srv.root / "opt/rmd-node-gw1/nodes/beta").exists())
        self.assertTrue((self.srv.root /
                         "etc/systemd/system/rmd-node-gw1.service").exists())
        log = self.srv.systemctl_log()
        self.assertNotIn("stop", log)
        self.assertNotIn("restart", log)

    def test_reinstall_gateway_without_mode_preserves_gateway(self):
        resp = self.srv.run(["install", "--name", "gw1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        manifest = (self.srv.root / "opt/rmd-node-gw1/.rmd-node-instance"
                    ).read_text(encoding="utf-8")
        self.assertIn("mode=gateway", manifest)

    def test_join_logical_under_standalone_refused(self):
        self.assertEqual(self.install("solo", IP2).returncode, 0)
        resp = self.srv.run(["join", "--gateway", "solo", "--name", "alpha"],
                            {"RMD_NODE_JOIN_CODE": CODE})
        self.assertNotEqual(resp.returncode, 0)


class UpdateUninstallTest(InstallerTestCase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        self.srv.set_listeners([])
        self.assertEqual(self.install("node2", IP2).returncode, 0)
        self.srv.clear_systemctl_log()

    def test_uninstall_only_named_instance(self):
        foreign_before = self.srv.foreign_snapshot()
        resp = self.srv.run(["uninstall", "--name", "node1", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse((self.srv.root / "opt/rmd-node-node1").exists())
        self.assertFalse((self.srv.root / "etc/rmd-node-node1").exists())
        self.assertFalse((self.srv.root /
                          "etc/systemd/system/rmd-node-node1.service").exists())
        self.assertTrue((self.srv.root / "opt/rmd-node-node2").exists())
        self.assertTrue((self.srv.root /
                         "etc/systemd/system/rmd-node-node2.service").exists())
        log = self.srv.systemctl_log()
        self.assertIn("systemctl stop rmd-node-node1.service", log)
        self.assertNotIn("node2", log)
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service", "rmd-node-node1-update.path"])
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())

    def test_update_rollback_restores_previous_binary(self):
        foreign_before = self.srv.foreign_snapshot()
        inst = self.srv.root / "opt/rmd-node-node1"
        old_binary = (inst / "bin/rmd-node").read_text(encoding="utf-8")
        credential_before = (inst / "data/node-credential.json").read_bytes()
        # New release binary differs; first start after update fails.
        write(self.srv.fake_binary, '#!/bin/sh\necho "rmd-node fake 2.0.0"\n')
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("برگشت", resp.stdout + resp.stderr)
        self.assertEqual((inst / "bin/rmd-node").read_text(encoding="utf-8"),
                         old_binary)
        self.assertEqual((inst / "data/node-credential.json").read_bytes(),
                         credential_before)
        self.assertTrue((self.srv.root / "opt/rmd-node-node2").exists())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service", "rmd-node-node1-update.path"])
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())

    def test_restart_only_named_instance(self):
        resp = self.srv.run(["restart", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        log = self.srv.systemctl_log()
        self.assertIn("systemctl restart rmd-node-node1.service", log)
        self.assertNotIn("node2", log)
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service", "rmd-node-node1-update.path"])

    def _stage_update(self, payload, sha=None):
        inst = self.srv.root / "opt/rmd-node-node1"
        staged = inst / "data/rmd-node.update"
        write(staged, payload, 0o755)
        digest = sha or hashlib.sha256(
            payload.encode()).hexdigest()
        write(inst / "data/update-staged.json",
              json.dumps({"version": "9.9.9", "sha256": digest,
                          "staged_at": 1}))
        return inst

    def test_staged_update_apply_via_restart(self):
        inst = self._stage_update('#!/bin/sh\necho new\n')
        resp = self.srv.run(["restart", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("echo new",
                      (inst / "bin/rmd-node").read_text())
        self.assertTrue((inst / "bin/rmd-node.prev").exists())
        self.assertFalse((inst / "data/rmd-node.update").exists())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service", "rmd-node-node1-update.path"])

    def test_staged_update_bad_checksum_untouched(self):
        inst = self.srv.root / "opt/rmd-node-node1"
        old = (inst / "bin/rmd-node").read_text()
        self._stage_update('#!/bin/sh\necho evil\n', sha="0" * 64)
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual((inst / "bin/rmd-node").read_text(), old)

    def test_staged_update_rollback_on_failed_start(self):
        inst = self.srv.root / "opt/rmd-node-node1"
        old = (inst / "bin/rmd-node").read_text()
        self._stage_update('#!/bin/sh\necho broken\n')
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.srv.run(["restart", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual((inst / "bin/rmd-node").read_text(), old)

    def test_logs_and_status_redact_code_and_credential(self):
        self.srv.set_journal(
            f"join_code={CODE}\n"
            f"WPDNS_NODE_JOIN_CODE={CODE}\n"
            f"Authorization: Bearer {FAKE_CREDENTIAL}\n"
            f"credential={FAKE_CREDENTIAL}\n"
            "normal log line\n")
        resp = self.srv.run(["logs", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertNotIn(FAKE_CREDENTIAL, resp.stdout + resp.stderr)
        self.assertIn("normal log line", resp.stdout)
        # Joined but not approved yet.
        resp = self.srv.run(["status", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertNotIn(FAKE_CREDENTIAL, resp.stdout + resp.stderr)
        self.assertIn("pending approval", resp.stdout)
        self.assertIn("سرویس کاربر نهایی فعال نیست", resp.stdout)
        for needle in FORBIDDEN:
            self.assertNotIn(needle, resp.stdout + resp.stderr, needle)
        # After admin approval the agent reports serving=true.
        write(self.srv.root / "opt/rmd-node-node1/data/status.json",
              '{"state":"serving","enabled":true,"serving":true,'
              '"joined":true}\n', 0o600)
        resp = self.srv.run(["status", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("سرویس کاربر نهایی فعال است", resp.stdout)



class JoinCodeAutoDetectTest(InstallerTestCase):
    def test_install_only_code_auto_ip_domain_pending(self):
        # No --name/--ip/--domain/--certificate: only the one-time code.
        self.srv.set_listeners([])
        self.srv.set_route(IP2)
        self.srv.set_hostname("node2.example.com")
        foreign_before = self.srv.foreign_snapshot()
        resp = self.srv.run(["install"], {"RMD_NODE_JOIN_CODE": CODE})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertNotIn(CODE, out)
        self.assertIn("IP نود خودکار تشخیص داده شد: " + IP2, out)
        self.assertIn("منتظر تأیید مدیر در پنل", out)
        self.assertIn("سرویس کاربر نهایی فعال نیست", out)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["bind_ip"], IP2)
        self.assertEqual(cfg["domain"], "node2.example.com")
        manifest = (inst / ".rmd-node-instance").read_text(encoding="utf-8")
        self.assertIn("ip_source=auto", manifest)
        self.assertIn("domain_source=auto", manifest)
        self.assertIn("join_state=pending-approval", manifest)
        # Certificate SAN covers the detected IP and domain.
        san = subprocess.run(
            ["openssl", "x509", "-in", str(inst / "certs/node.crt"),
             "-noout", "-ext", "subjectAltName"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(san.returncode, 0, san.stderr)
        self.assertIn(IP2, san.stdout)
        self.assertIn("node2.example.com", san.stdout)
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service", "rmd-node-node1-update.path"])

    def test_preflight_auto_ip_read_only(self):
        before = self.srv.snapshot()
        resp = self.srv.run(["preflight"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("IP نود خودکار تشخیص داده شد: " + IP1, resp.stdout)
        self.assertIn("کد مصرف نشد", resp.stdout)
        self.assertEqual(before, self.srv.snapshot())
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable", "enable"):
            self.assertNotIn(f"systemctl {verb}", log)

    def test_install_dry_run_changes_nothing_and_keeps_code(self):
        before = self.srv.snapshot()
        resp = self.srv.run(["install", "--name", "node1", "--dry-run"],
                            {"RMD_NODE_JOIN_CODE": CODE})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("dry-run", resp.stdout)
        self.assertIn("کد یک‌بارمصرف پرسیده/مصرف نشد", resp.stdout)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertEqual(before, self.srv.snapshot())
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable", "enable"):
            self.assertNotIn(f"systemctl {verb}", log)

    def test_conflict_does_not_consume_code(self):
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("xray",pid=111,fd=7))',
        ])
        before = self.srv.snapshot()
        resp = self.install()
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        self.assertIn("کد یک‌بارمصرف مصرف نشد", resp.stderr)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertEqual(before, self.srv.snapshot())

    def test_join_code_in_argv_rejected_without_echo(self):
        before = self.srv.snapshot()
        resp = self.srv.run(["install", "--join-code", CODE])
        self.assertNotEqual(resp.returncode, 0)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertIn("RMD_NODE_JOIN_CODE", resp.stderr)
        self.assertEqual(before, self.srv.snapshot())

    def test_install_without_code_waits_then_legacy_env_join(self):
        resp = self.install(env_extra={"RMD_NODE_JOIN_CODE": ""})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("هنوز وصل نشده", resp.stdout + resp.stderr)
        log = self.srv.systemctl_log()
        self.assertNotIn("restart rmd-node-node1.service", log)
        resp = self.srv.run(["status", "--name", "node1"])
        self.assertIn("هنوز وصل نشده", resp.stdout)
        # Legacy env name still works for compatibility.
        resp = self.srv.run(["join", "--name", "node1"],
                            {"RMD_NODE_JOIN_TOKEN": CODE})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertIn("منتظر تأیید مدیر در پنل", resp.stdout)
        env_text = (self.srv.root / "etc/rmd-node-node1/node.env"
                    ).read_text(encoding="utf-8")
        self.assertNotIn(CODE, env_text)

    def test_join_code_file(self):
        self.srv.set_listeners([])
        code_file = self.srv.base / "join-code.txt"
        write(code_file, CODE + "\n", 0o600)
        resp = self.srv.run(
            ["install", "--name", "node2", "--ip", IP2,
             "--join-code-file", str(code_file)])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn(CODE, resp.stdout + resp.stderr)
        self.assertIn("منتظر تأیید مدیر در پنل", resp.stdout)
        self.assertTrue((self.srv.root /
                         "opt/rmd-node-node2/data/node-credential.json"
                         ).exists())

    def test_no_domain_option_skips_detected_hostname(self):
        self.srv.set_listeners([])
        self.srv.set_hostname("node1.example.com")
        resp = self.install(extra=["--no-domain"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg = json.loads((self.srv.root / "opt/rmd-node-node1/node.json"
                          ).read_text(encoding="utf-8"))
        self.assertNotIn("domain", cfg)


if __name__ == "__main__":
    unittest.main()
