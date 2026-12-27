#!/usr/bin/env python3
"""RMD node installer: isolation on a shared server (fake root + mocks).

The installer must coexist with other panels, Sanaei/3x-ui and other nodes:
one-time join code only (no manual certificate/IP), auto IP/domain,
self-generated node key/certificate, outbound join with pending approval
(end-user service inactive until approval), read-only preflight/dry-run,
stop before any change or code consumption on a same-IP port conflict,
per-instance user/dir/unit/bind/limits, gateway mode where every node is
a separate panel connection (own panel URL, join code, credential and
data dir under panels[]; the gateway only shares 53/80/443), a numbered
usage menu with no node name in the command, and update/uninstall
touching only the named node/instance.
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
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "install-rmd-node.sh"

IP1 = "203.0.113.10"
IP2 = "203.0.113.11"
CODE = "RMD-JOIN-CODE-9876543210"
CODE2 = "RMD-JOIN-CODE-1111111111"
CODE3 = "RMD-JOIN-CODE-2222222222"
PANEL_A = "https://panel-a.example.com"
PANEL_B = "https://panel-b.example.com"
PANEL_C = "https://panel-c.example.com"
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
    # Round 24: the binary (not the script) may add exactly the
    # inbound TCP 853/8443 rules via ufw/firewalld/iptables/
    # nftables; destructive firewall ops stay forbidden.
    "iptables -F", "iptables --flush", "nft flush",
    "ufw --force reset", "firewall-cmd --reload",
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
        write(self.root / "proc/meminfo",
              "MemTotal:       8192000 kB\nMemAvailable:    4194304 kB\n",
              0o644)
        write(self.root / "proc/loadavg", "0.10 0.20 0.30 1/100 123\n",
              0o644)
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
        # The fake binary also simulates `node apply-staged-update`
        # (the Go applier the installer now delegates to): verify
        # staged checksum, snapshot .prev, swap, restart the unit
        # via the systemctl stub, roll back on failed restart, and
        # re-pin the root checksum record. Paths derive from the
        # -config location so the fake root is never escaped.
        write(self.fake_binary, """#!/bin/sh
if [ "$1" = "node" ] && [ "$2" = "rotate-credential" ]; then
  # Simulate `node rotate-credential` (reinstall --new-token):
  # every panel connection credential is replaced in place; the
  # raw token is never printed. State files force failure modes:
  # rotate-fail = clean refusal (old token valid, exit 1),
  # rotate-unverified = new token installed, exit 3.
  shift 2
  config=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -config) config="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  inst=$(dirname "$config")
  base=$(dirname "$(dirname "$(dirname "$inst")")")
  if [ -f "$base/state/rotate-fail" ]; then
    echo "چرخش توکن نود: پنل این نود در دسترس نیست؛ توکن قبلی سالم ماند" >&2
    exit 1
  fi
  for cred_file in "$inst"/data/panels/*/node-credential.json; do
    [ -f "$cred_file" ] || continue
    panel_name=$(basename "$(dirname "$cred_file")")
    sed -i 's/"credential":"[^"]*"/"credential":"fake-new-credential-'$panel_name'"/' "$cred_file"
    echo "توکن جدید اتصال «$panel_name» صادر و نصب شد؛ توکن قبلی آن باطل شد."
  done
  if [ -f "$base/state/rotate-unverified" ]; then
    echo "چرخش توکن نود: تأیید نهایی چرخش از پنل گرفته نشد" >&2
    exit 3
  fi
  exit 0
fi
if [ "$1" = "node" ] && [ "$2" = "apply-staged-update" ]; then
  shift 2
  config=""; unit=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -config) config="$2"; shift 2 ;;
      -unit) unit="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  inst=$(dirname "$config")
  name=$(basename "$inst" | sed 's/^rmd-node-//')
  etc="$inst/../../etc/rmd-node-$name"
  meta="$inst/data/update-staged.json"
  staged="$inst/data/rmd-node.update"
  bin="$inst/bin/rmd-node"
  [ -f "$meta" ] || exit 0
  want=$(sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\\([0-9a-f]*\\)".*/\\1/p' "$meta" | head -n 1)
  got=$(sha256sum "$staged" | awk '{print $1}')
  if [ "$got" != "$want" ]; then
    echo "staged update checksum mismatch want=$want got=$got meta=$meta staged=$staged" >&2; exit 1
  fi
  cp -f "$bin" "$bin.prev" && chmod 0755 "$bin.prev" || exit 1
  cp -f "$staged" "$bin.new" && chmod 0755 "$bin.new" || exit 1
  mv -f "$bin.new" "$bin"
  if systemctl restart "$unit" && systemctl is-active --quiet "$unit"; then
    sha256sum "$bin" | awk '{print $1}' > "$etc/binary.sha256"
    cp -f "$meta" "$inst/data/update-applied.json"
    rm -f "$staged" "$meta"
    exit 0
  fi
  cp -f "$meta" "$inst/data/update-failed.json" 2>/dev/null || true
  mv -f "$bin.prev" "$bin"
  sha256sum "$bin" | awk '{print $1}' > "$etc/binary.sha256"
  systemctl restart "$unit" || true
  mv -f "$meta" "$meta.failed" 2>/dev/null || true
  echo "update failed health check and was rolled back" >&2
  exit 1
fi
echo "rmd-node fake 1.0.0"
""")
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

    def fail_daemon_reload(self, always=True):
        name = "fail-daemon-reload" if always else "fail-daemon-reload-once"
        write(self.state / name, "1\n", 0o644)

    def unit_active(self, unit):
        return (self.state / "units" / f"{unit}.active").exists()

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
    date +%s > "{state}/units/$unit.entered"
    # Identity status the real daemon writes on startup
    # (round 9 health checks name/version/bind/started_at).
    case "$unit" in
      rmd-node-*.service)
        inst=$(printf '%s' "$unit" | sed 's/^rmd-node-//; s/\\.service$//')
        if [ ! -f "{state}/no-identity-status" ] && [ -d "{self.root}/opt/rmd-node-$inst/data" ]; then
          bind=$(sed -n 's/.*"bind_ip"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p' "{self.root}/opt/rmd-node-$inst/node.json" 2>/dev/null | head -n 1)
          now=$(date +%s)
          printf '{{"name":"%s","version":"v1.0.0","bind_ip":"%s","started_at":%s,"updated_at":%s}}\\n' "$inst" "$bind" "$now" "$now" > "{self.root}/opt/rmd-node-$inst/data/status.json"
        fi
        ;;
    esac
    # Simulate the node agent spending each panel connection's own
    # one-time code outbound and landing in pending approval: separate
    # credential/status in that panel's data dir, code file scrubbed.
    case "$unit" in
      rmd-node-*.service)
        inst=$(printf '%s' "$unit" | sed 's/^rmd-node-//; s/\\.service$//')
        for join_file in "{self.root}/opt/rmd-node-$inst"/data/panels/*/join-code; do
          [ -f "$join_file" ] || continue
          if grep -q '[^[:space:]]' "$join_file"; then
            panel_dir=$(dirname "$join_file")
            panel_name=$(basename "$panel_dir")
            printf '{{"node_id":"%s","credential":"{FAKE_CREDENTIAL}-%s"}}\n' \
              "$panel_name" "$panel_name" > "$panel_dir/node-credential.json"
            printf '{{"state":"disabled","enabled":false,"serving":false,"joined":true}}\n' \
              > "$panel_dir/status.json"
            : > "$join_file"
          fi
        done
        ;;
    esac ;;
  stop)
    if [ -f "{state}/fail-stop-$1" ]; then exit 1; fi
    rm -f "{state}/units/$1.active" ;;
  show)
    unit="$1"; shift
    case "$*" in
      *MainPID*) echo 4242 ;;
      *ActiveEnterTimestamp*)
        if [ -f "{state}/units/$unit.entered" ]; then
          date -d "@$(cat "{state}/units/$unit.entered")" '+%Y-%m-%d %H:%M:%S'
        fi ;;
    esac ;;
  daemon-reload)
    if [ -f "{state}/fail-daemon-reload" ]; then
      echo "daemon-reload failed" >&2; exit 1
    fi
    if [ -f "{state}/fail-daemon-reload-once" ]; then
      rm -f "{state}/fail-daemon-reload-once"
      echo "daemon-reload failed" >&2; exit 1
    fi ;;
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
    def run(self, args, env_extra=None, input_text=None):
        env = dict(os.environ)
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env["RMD_NODE_ROOT"] = str(self.root)
        env["RMD_NODE_TEST_BINARY"] = str(self.fake_binary)
        env["RMD_NODE_HEALTH_STABLE"] = "1"
        env["RMD_NODE_JOIN_WAIT_SECONDS"] = "0"
        env["TMPDIR"] = str(self.tmpdir)
        env.pop("RMD_NODE_JOIN_CODE", None)
        env.pop("RMD_NODE_JOIN_TOKEN", None)
        env["RMD_PANEL_URL"] = PANEL_A
        env.update(env_extra or {})
        return subprocess.run(
            ["bash", str(SCRIPT)] + args,
            capture_output=True, text=True, env=env, timeout=60,
            input=input_text,
            stdin=None if input_text is not None else subprocess.DEVNULL)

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
            if verb in ("is-active", "is-failed", "is-enabled", "show"):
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
                env_extra=None, panel=PANEL_A, code=CODE):
        args = ["install", "--name", name]
        if mode:
            args += ["--mode", mode]
        if ip:
            args += ["--ip", ip]
        env = {"RMD_NODE_JOIN_CODE": code, "RMD_PANEL_URL": panel}
        env.update(env_extra or {})
        return self.srv.run(args + (extra or []), env)

    def config(self, instance):
        return json.loads(
            (self.srv.root / f"opt/rmd-node-{instance}/node.json")
            .read_text(encoding="utf-8"))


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
        self.assertIn("هر نود پنل، کد، کلید", resp.stdout)
        self.assertIn("درگاه فقط پورت", resp.stdout)
        self.assertIn("install-rmd-node.sh usage\n", resp.stdout)
        self.assertNotIn("usage --name", resp.stdout)
        self.assertNotIn("usage --gateway", resp.stdout)
        self.assertNotIn("join --gateway", resp.stdout)
        self.assertNotIn("منطقی", resp.stdout)
        self.assertNotIn("کد جدا ندارد", resp.stdout)

    def test_binary_checksums_match_panel_installer(self):
        # Both installers download the same release binary; a stale
        # checksum in either one breaks installs after preflight.
        panel = (ROOT / "scripts" / "install-rmd-panel.sh").read_text(
            encoding="utf-8")
        for var in ("RELEASE_SHA256_AMD64", "RELEASE_SHA256_ARM64"):
            node_val = re.search(rf'{var}="([0-9a-f]{{64}})"', self.text)
            panel_val = re.search(rf'{var}="([0-9a-f]{{64}})"', panel)
            self.assertIsNotNone(node_val, var)
            self.assertIsNotNone(panel_val, var)
            self.assertEqual(node_val.group(1), panel_val.group(1), var)

    def test_panel_reinstall_helper_contract(self):
        # نصب مجدد از داخل پنل: the root helper watches the agent's
        # reinstall request file beside the staged-update metadata,
        # runs the verified binary's apply-reinstall-request (never
        # the request file as code), and the token can be scoped to
        # the requesting connection. Lorena's initial install
        # command stays byte-identical.
        for needle in (
            "reinstall-request.json",
            "reinstall-request.json.processing",
            "apply-reinstall-request",
            "--new-token-panel",
            "RMD_NODE_INSTALLER_LOCK_HELD",
            "RMD_NODE_SKIP_UPDATE_WATCHER_START",
            "TimeoutStartSec=2400s",
            "curl -fsSL https://github.com/RMDxRambod/RMD-Panel/releases/latest/download/install-rmd-node.sh | sudo bash -s -- install",
        ):
            self.assertIn(needle, self.text, needle)
        resp = subprocess.run(
            ["bash", str(SCRIPT), "reinstall", "--new-token-panel", "x"],
            capture_output=True, text=True, timeout=30)
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("--new-token-panel", resp.stderr)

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

    def test_ss_failure_is_a_clear_persian_error_not_silent(self):
        write(self.srv.bin / "ss", '#!/bin/sh\nexit 1\n')
        resp = self.srv.run(["preflight", "--ip", IP1])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("بررسی پورت‌های سرور با ss ناموفق بود",
                      resp.stdout + resp.stderr)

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
        self.assertIn("سرویس کاربر نهایی این نود فعال نیست", out)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["mode"], "dedicated")
        self.assertNotIn("panel_url", cfg)
        self.assertEqual(cfg["panels"], [{
            "name": "node1",
            "panel_url": PANEL_A,
            "data_dir": "/opt/rmd-node-node1/data/panels/node1",
            "join_code_file":
                "/opt/rmd-node-node1/data/panels/node1/join-code",
        }])
        self.assertEqual(cfg["bind_ip"], IP1)
        self.assertEqual(cfg["public_ip"], IP1)
        self.assertEqual(cfg["dns_port"], 53)
        self.assertEqual(cfg["http_port"], 80)
        self.assertEqual(cfg["https_port"], 443)
        self.assertTrue(cfg["instance_id"].startswith("node-node1-"))
        self.assertEqual(cfg["tls"]["dot_port"], 853)
        self.assertEqual(stat.S_IMODE(os.stat(inst / "node.json").st_mode), 0o600)
        # Regression: bin stays root-owned, but the per-instance service
        # user must be able to traverse it and execute the public binary.
        # 0750 root:root made systemd fail with Permission denied.
        self.assertEqual(stat.S_IMODE(os.stat(inst / "bin").st_mode), 0o755)
        self.assertEqual(
            stat.S_IMODE(os.stat(inst / "bin/rmd-node").st_mode), 0o755)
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
        # Panel reinstall rides the same root helper/path unit: the
        # watcher sees the agent's request file, the helper runs
        # the verified binary's apply-reinstall-request, and the
        # oneshot budget covers a full installer run.
        self.assertIn("TimeoutStartSec=2400s", update_unit)
        path_unit = (self.srv.root /
                     "etc/systemd/system/rmd-node-node1-update.path"
                     ).read_text(encoding="utf-8")
        self.assertIn(
            "PathExists=/opt/rmd-node-node1/data/reinstall-request.json",
            path_unit)
        helper = (self.srv.root /
                  "etc/rmd-node-node1/apply-staged-update.sh"
                  ).read_text(encoding="utf-8")
        self.assertIn("apply-reinstall-request", helper)
        self.assertIn(
            'REINSTALL_REQ=/opt/rmd-node-node1/data/reinstall-request.json',
            helper)
        env_file = self.srv.root / "etc/rmd-node-node1/node.env"
        self.assertEqual(stat.S_IMODE(os.stat(env_file).st_mode), 0o600)
        # One-time code was spent outbound and scrubbed from its own
        # join-code file and from env; credential is in its own data dir.
        self.assertNotIn(CODE, env_file.read_text(encoding="utf-8"))
        join_file = inst / "data/panels/node1/join-code"
        self.assertEqual(join_file.read_text(encoding="utf-8"), "")
        self.assertEqual(stat.S_IMODE(os.stat(join_file).st_mode), 0o600)
        self.assertTrue(
            (inst / "data/panels/node1/node-credential.json").exists())
        self.assertFalse((inst / "data/node-credential.json").exists())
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

    def test_panel_url_with_hidden_path_normalized_to_origin(self):
        # Regression: the customer copied the panel address from the
        # browser (hidden admin path + /ui, custom port). Join must go
        # to the panel root, the stored config must hold only the
        # origin, and no output may print the hidden path.
        browser_url = "https://panel-a.example.com:88/hiddenpath/ui"
        resp = self.install(panel=browser_url)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("مسیر اضافهٔ آدرس پنل حذف شد", out)
        self.assertIn("https://panel-a.example.com:88", out)
        self.assertNotIn("hiddenpath", out)
        cfg = self.config("node1")
        self.assertEqual(cfg["panels"][0]["panel_url"],
                         "https://panel-a.example.com:88")
        # status on the healed install also shows only the origin.
        resp = self.srv.run(["status", "--name", "node1"])
        self.assertNotIn("hiddenpath", resp.stdout + resp.stderr)

    def test_second_standalone_same_ip_refused_gateway_suggested(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        resp = self.install("node2", IP1)
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        self.assertIn("gateway", resp.stdout + resp.stderr)
        self.assertFalse((self.srv.root / "opt/rmd-node-node2").exists())

    def test_fresh_install_same_ip_adds_separate_connection(self):
        # First customer standalone on IP1; a fresh install on the same
        # server/IP asks for the second customer's own panel/code and
        # adds a separate connection to the shared gateway. The second
        # node must not land on the first customer's panel.
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        resp = self.install("alpha", IP1, mode=None, panel=PANEL_B,
                            code=CODE2)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertNotIn(CODE2, out)
        self.assertIn(PANEL_B, out)
        self.assertIn("اتصال جدا", out)
        cfg = self.config("node1")
        self.assertEqual(cfg["mode"], "gateway")
        self.assertEqual([p["name"] for p in cfg["panels"]],
                         ["node1", "alpha"])
        self.assertEqual(cfg["panels"][0]["panel_url"], PANEL_A)
        self.assertEqual(cfg["panels"][1], {
            "name": "alpha",
            "panel_url": PANEL_B,
            "data_dir": "/opt/rmd-node-node1/data/panels/alpha",
            "join_code_file":
                "/opt/rmd-node-node1/data/panels/alpha/join-code",
        })
        inst = self.srv.root / "opt/rmd-node-node1"
        self.assertTrue(
            (inst / "data/panels/node1/node-credential.json").exists())
        self.assertTrue(
            (inst / "data/panels/alpha/node-credential.json").exists())
        self.assertNotEqual(
            (inst / "data/panels/node1/node-credential.json").read_bytes(),
            (inst / "data/panels/alpha/node-credential.json").read_bytes())
        self.assertFalse((self.srv.root / "opt/rmd-node-alpha").exists())

    def test_reinstall_idempotent_preserves_identity_cert_credential(self):
        self.assertEqual(self.install().returncode, 0)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg = json.loads((inst / "node.json").read_text(encoding="utf-8"))
        instance_id = cfg["instance_id"]
        cert_before = (inst / "certs/node.crt").read_bytes()
        key_before = (inst / "certs/node.key").read_bytes()
        credential_before = (inst / "data/panels/node1/node-credential.json").read_bytes()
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
        self.assertEqual((inst / "data/panels/node1/node-credential.json").read_bytes(),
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

    def test_fresh_install_daemon_reload_failure_rolls_back(self):
        self.srv.fail_daemon_reload(always=True)
        resp = self.install()
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("daemon-reload", resp.stdout + resp.stderr)
        self.assertFalse((self.srv.root / "opt/rmd-node-node1").exists())
        self.assertFalse((self.srv.root / "etc/rmd-node-node1").exists())
        self.assertFalse((self.srv.root /
                          "etc/systemd/system/rmd-node-node1.service").exists())
        self.assertFalse((self.srv.state / "users/rmd-node-node1").exists())
        self.assertFalse(self.srv.unit_active("rmd-node-node1.service"))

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
        resp = self.install("gw1", IP1, mode="gateway",
                            panel=PANEL_A, code=CODE)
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

    def add_node(self, name, panel, code, extra=None):
        # Fresh install on the same server/IP: separate connection to
        # the existing gateway, with this customer's own panel/code.
        return self.install(name, IP1, mode=None, panel=panel, code=code,
                            extra=extra)

    def test_each_node_separate_panel_code_and_credential(self):
        for name, panel, code in (("alpha", PANEL_B, CODE2),
                                  ("beta", PANEL_C, CODE3)):
            resp = self.add_node(name, panel, code)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
            out = resp.stdout + resp.stderr
            self.assertNotIn(code, out)
            self.assertIn(panel, out)
            self.assertIn("اتصال جدا", out)
            self.assertIn("منتظر تأیید مدیر در پنل همان مشتری", out)
            self.assertFalse((self.srv.root / f"opt/rmd-node-{name}").exists())
        cfg = self.config("gw1")
        self.assertEqual(cfg["mode"], "gateway")
        self.assertNotIn("panel_url", cfg)
        self.assertEqual(cfg["panels"], [
            {"name": "gw1", "panel_url": PANEL_A,
             "data_dir": "/opt/rmd-node-gw1/data/panels/gw1",
             "join_code_file": "/opt/rmd-node-gw1/data/panels/gw1/join-code"},
            {"name": "alpha", "panel_url": PANEL_B,
             "data_dir": "/opt/rmd-node-gw1/data/panels/alpha",
             "join_code_file":
                 "/opt/rmd-node-gw1/data/panels/alpha/join-code"},
            {"name": "beta", "panel_url": PANEL_C,
             "data_dir": "/opt/rmd-node-gw1/data/panels/beta",
             "join_code_file": "/opt/rmd-node-gw1/data/panels/beta/join-code"},
        ])
        inst = self.srv.root / "opt/rmd-node-gw1"
        credentials = set()
        for name in ("gw1", "alpha", "beta"):
            cred = inst / f"data/panels/{name}/node-credential.json"
            self.assertTrue(cred.exists(), name)
            credentials.add(cred.read_bytes())
            join_file = inst / f"data/panels/{name}/join-code"
            self.assertEqual(join_file.read_text(encoding="utf-8"), "")
            self.assertEqual(
                stat.S_IMODE(os.stat(join_file).st_mode), 0o600)
        self.assertEqual(len(credentials), 3)
        # One shared gateway process/unit only; no extra bind/unit.
        units = sorted(p.name for p in
                       (self.srv.root / "etc/systemd/system").glob("*.service"))
        self.assertEqual(units, ["rmd-node-gw1-update.service",
                                 "rmd-node-gw1.service"])
        log = self.srv.systemctl_log()
        self.assertIn("systemctl restart rmd-node-gw1.service", log)
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-gw1.service", "rmd-node-gw1-update.service",
                   "rmd-node-gw1-update.path"])

    def test_old_join_gateway_command_removed(self):
        before = self.config("gw1")
        resp = self.srv.run(["join", "--gateway", "gw1", "--name", "alpha"],
                            {"RMD_NODE_JOIN_CODE": CODE2,
                             "RMD_PANEL_URL": PANEL_B})
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("حذف شده", resp.stdout + resp.stderr)
        self.assertIn("install --gateway gw1 --name alpha",
                      resp.stdout + resp.stderr)
        self.assertEqual(self.config("gw1"), before)
        self.assertFalse(
            (self.srv.root / "opt/rmd-node-gw1/data/panels/alpha").exists())

    def test_add_node_requires_own_panel_and_code(self):
        # Panel is never taken from the first customer.
        resp = self.add_node("alpha", "", CODE2)
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("آدرس پنل همین مشتری", resp.stdout + resp.stderr)
        resp = self.add_node("alpha", PANEL_B, "")
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("کد یک‌بارمصرف همین مشتری", resp.stdout + resp.stderr)
        self.assertEqual([p["name"] for p in self.config("gw1")["panels"]],
                         ["gw1"])

    def test_node_cannot_move_to_another_panel(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        before = self.config("gw1")
        resp = self.add_node("alpha", PANEL_A, CODE3)
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("به پنل دیگری منتقل نمی‌شود",
                      resp.stdout + resp.stderr)
        self.assertEqual(self.config("gw1"), before)

    def test_status_and_list_per_node(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        resp = self.srv.run(["status", "--gateway", "gw1", "--name", "alpha"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("نود: alpha", resp.stdout)
        self.assertIn(PANEL_B, resp.stdout)
        self.assertIn("pending approval", resp.stdout)
        self.assertNotIn(CODE2, resp.stdout + resp.stderr)
        # Without --gateway the connection is found on its own.
        resp = self.srv.run(["status", "--name", "alpha"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn(PANEL_B, resp.stdout)
        resp = self.srv.run(["status", "--name", "gw1"])
        self.assertIn("alpha", resp.stdout)
        self.assertIn(PANEL_A, resp.stdout)
        self.assertIn(PANEL_B, resp.stdout)
        resp = self.srv.run(["list"])
        self.assertIn("gw1", resp.stdout)
        self.assertIn("alpha", resp.stdout)
        self.assertIn(PANEL_B, resp.stdout)
        self.assertIn("pending-approval", resp.stdout)

    def run_pty(self, args, env_extra, inputs):
        import fcntl, pty, select, termios
        env = dict(os.environ)
        env["PATH"] = f"{self.srv.bin}:{env['PATH']}"
        env["RMD_NODE_ROOT"] = str(self.srv.root)
        env["RMD_NODE_TEST_BINARY"] = str(self.srv.fake_binary)
        env["RMD_NODE_HEALTH_STABLE"] = "1"
        env["RMD_NODE_JOIN_WAIT_SECONDS"] = "0"
        env["TMPDIR"] = str(self.srv.tmpdir)
        env.pop("RMD_PANEL_URL", None)
        env.pop("RMD_NODE_JOIN_CODE", None)
        env.update(env_extra or {})
        master, slave = pty.openpty()

        def preexec():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        proc = subprocess.Popen(
            ["bash", str(SCRIPT)] + args,
            stdin=slave, stdout=slave, stderr=slave, env=env,
            close_fds=True, preexec_fn=preexec)
        os.close(slave)
        for line in inputs:
            os.write(master, (line + "\n").encode())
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
        return proc.returncode, out.decode("utf-8", "replace")

    def test_install_prompts_node_name_panel_and_code(self):
        # Fresh node on the same server: name, this customer's panel
        # address and this customer's code are all asked, in order.
        rc, text = self.run_pty(
            ["install", "--ip", IP1], {}, ["alpha", PANEL_B, CODE2])
        self.assertEqual(rc, 0, text)
        self.assertIn("اسم نود را وارد کنید", text)
        self.assertIn("آدرس پنل همین مشتری", text)
        self.assertIn("کد یک‌بارمصرف اتصال همین مشتری", text)
        self.assertLess(text.index("اسم نود"), text.index("آدرس پنل"))
        self.assertLess(text.index("آدرس پنل"), text.index("کد یک‌بارمصرف"))
        panels = self.config("gw1")["panels"]
        self.assertEqual(panels[-1]["name"], "alpha")
        self.assertEqual(panels[-1]["panel_url"], PANEL_B)

    def test_install_host_name_reaches_panel_and_code_prompts(self):
        # Regression: "node host" (space) is rejected and re-asked, then
        # a valid name like "host" must continue to the panel-address
        # and join-code prompts — never exit silently. A hostname that
        # does not resolve (hostname -f fails) must not kill the
        # installer either; the domain is optional.
        write(self.srv.bin / "hostname",
              '#!/bin/sh\necho "hostname: Name or service not known" >&2\nexit 1\n')
        rc, text = self.run_pty(
            ["install", "--ip", IP2], {},
            ["node host", "host", PANEL_B, CODE2])
        self.assertEqual(rc, 0, text)
        self.assertIn("نام نود معتبر نیست", text)
        self.assertIn("اسم نود: «host»", text)
        self.assertIn("آدرس پنل همین مشتری", text)
        self.assertIn("کد یک‌بارمصرف اتصال همین مشتری", text)
        self.assertLess(text.index("اسم نود: «host»"),
                        text.index("آدرس پنل"))
        self.assertLess(text.index("آدرس پنل"),
                        text.index("کد یک‌بارمصرف"))
        self.assertTrue((self.srv.root / "opt/rmd-node-host").exists(),
                        text)
        cfg = self.config("host")
        self.assertEqual(cfg["panels"][0]["name"], "host")
        self.assertEqual(cfg["panels"][0]["panel_url"], PANEL_B)

    def test_install_prompts_node_name(self):
        # No --name on a free IP: installer asks for the node name and
        # installs under exactly that name.
        rc, text = self.run_pty(
            ["install", "--ip", IP2],
            {"RMD_PANEL_URL": PANEL_A, "RMD_NODE_JOIN_CODE": CODE},
            ["alpha-node"])
        self.assertEqual(rc, 0, text)
        self.assertIn("اسم نود را وارد کنید", text)
        self.assertTrue((self.srv.root / "opt/rmd-node-alpha-node").exists(),
                        text)
        # With --name given, it must not ask again.
        self.srv.set_listeners([])
        resp = self.srv.run(["install", "--name", "alpha-node", "--ip", IP2],
                            {"RMD_NODE_JOIN_CODE": CODE,
                             "RMD_PANEL_URL": PANEL_A})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertNotIn("اسم نود را وارد کنید", resp.stdout + resp.stderr)

    def test_usage_numbered_menu(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        self.assertEqual(self.add_node("beta", PANEL_C, CODE3).returncode, 0)
        # The installed binary renders the report; the installer shows a
        # numbered list, reads the choice and prints only name,
        # online/offline and today/month/total — no user IP.
        write(self.srv.root / "opt/rmd-node-gw1/bin/rmd-node",
              '#!/bin/sh\n'
              'tenant=""; prev=""\n'
              'for a in "$@"; do [ "$prev" = "-tenant" ] && tenant="$a"; prev="$a"; done\n'
              'echo "args:$*"\n'
              'echo "نام نود: $tenant"\n'
              'echo "  وضعیت: آنلاین"\n'
              'echo "  مصرف امروز: 4 مگابایت"\n'
              'echo "  مصرف این ماه: 9 مگابایت"\n'
              'echo "  مصرف کل: 12 مگابایت"\n'
              'echo "  آی‌پی کاربر: 198.51.100.7"\n'
              f'echo "  join_code={CODE3}"\n')
        # Choose beta (3rd) with a Persian digit; no name in the command.
        resp = self.srv.run(["usage"], input_text="۳\n")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("۱. gw1", out)
        self.assertIn("۲. alpha", out)
        self.assertIn("۳. beta", out)
        self.assertIn("یکی از نودها را انتخاب کن", out)
        self.assertIn("نام نود: beta", out)
        self.assertIn("آنلاین", out)
        self.assertIn("مصرف امروز", out)
        self.assertIn("مصرف این ماه", out)
        self.assertIn("مصرف کل", out)
        self.assertNotIn("198.51.100.7", out)
        self.assertNotIn("آی‌پی کاربر", out)
        self.assertNotIn("args:", out)
        self.assertNotIn(CODE3, out)
        # Invalid choice and name-in-command are refused.
        resp = self.srv.run(["usage"], input_text="9\n")
        self.assertNotEqual(resp.returncode, 0)
        resp = self.srv.run(["usage", "--name", "alpha"], input_text="1\n")
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("لیست شماره‌دار", resp.stdout + resp.stderr)

    def test_compact_config_and_usage_by_panel_status(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        # A compact (single-line) node.json must still be read exactly.
        cfg_path = self.srv.root / "opt/rmd-node-gw1/node.json"
        cfg_path.write_text(json.dumps(self.config("gw1")),
                            encoding="utf-8")
        self.assertEqual(self.add_node("beta", PANEL_C, CODE3).returncode, 0)
        self.assertEqual(
            [(p["name"], p["panel_url"])
             for p in self.config("gw1")["panels"]],
            [("gw1", PANEL_A), ("alpha", PANEL_B), ("beta", PANEL_C)])
        # Same tenant_id on two panels: usage follows the panel field,
        # sums only alpha, and never shows a user IP.
        import time
        status = {
            "name": "gw1", "serving": True,
            "updated_at": int(time.time()),
            "tenants": [
                {"tenant_id": "node-1", "panel": "alpha",
                 "name": "نود آلفا", "online": True,
                 "usage_today_bytes": 1048576,
                 "usage_month_bytes": 2097152,
                 "usage_total_bytes": 3145728},
                {"tenant_id": "node-1", "panel": "beta",
                 "name": "نود بتا", "online": True,
                 "usage_today_bytes": 999999999,
                 "usage_month_bytes": 999999999,
                 "usage_total_bytes": 999999999},
            ],
            "panels": [
                {"name": "alpha", "state": "serving", "serving": True},
                {"name": "beta", "state": "serving", "serving": True},
            ],
        }
        write(self.srv.root / "opt/rmd-node-gw1/data/status.json",
              json.dumps(status), 0o644)
        write(self.srv.root / "opt/rmd-node-gw1/bin/rmd-node",
              '#!/bin/sh\necho should-not-run 198.51.100.9\nexit 9\n')
        resp = self.srv.run(["usage"], input_text="2\n")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("نام نود: alpha", out)
        self.assertIn("وضعیت: آنلاین", out)
        self.assertIn("مصرف امروز: 1 مگابایت", out)
        self.assertIn("مصرف این ماه: 2 مگابایت", out)
        self.assertIn("مصرف کل: 3 مگابایت", out)
        self.assertNotIn("should-not-run", out)
        self.assertNotIn("198.51.100.9", out)
        self.assertNotIn("999", out)

    def test_uninstall_one_node_only_itself(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        self.assertEqual(self.add_node("beta", PANEL_C, CODE3).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-gw1"
        beta_cred = (inst / "data/panels/beta/node-credential.json").read_bytes()
        self.srv.clear_systemctl_log()
        resp = self.srv.run(["uninstall", "--gateway", "gw1",
                             "--name", "alpha", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse((inst / "data/panels/alpha").exists())
        self.assertTrue((inst / "data/panels/beta").exists())
        self.assertEqual(
            (inst / "data/panels/beta/node-credential.json").read_bytes(),
            beta_cred)
        self.assertEqual([p["name"] for p in self.config("gw1")["panels"]],
                         ["gw1", "beta"])
        self.assertTrue((self.srv.root /
                         "etc/systemd/system/rmd-node-gw1.service").exists())
        log = self.srv.systemctl_log()
        self.assertIn("systemctl restart rmd-node-gw1.service", log)
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-gw1.service", "rmd-node-gw1-update.service",
                   "rmd-node-gw1-update.path"])
        # Deleting by node name alone finds its gateway too.
        resp = self.srv.run(["uninstall", "--name", "beta", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual([p["name"] for p in self.config("gw1")["panels"]],
                         ["gw1"])

    def test_uninstall_connection_keep_data_then_reinstall_same_name(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-gw1"
        alpha = inst / "data/panels/alpha"
        write(alpha / "usage-history.txt", "kept\n", 0o600)
        resp = self.srv.run(["uninstall", "--gateway", "gw1", "--name",
                             "alpha", "--keep-data", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual([p["name"] for p in self.config("gw1")["panels"]],
                         ["gw1"])
        # Data stays, but the deleted connection's code/credential/status
        # must not make a same-name reinstall look already joined.
        self.assertEqual((alpha / "usage-history.txt").read_text(), "kept\n")
        self.assertFalse((alpha / "node-credential.json").exists())
        self.assertFalse((alpha / "status.json").exists())
        self.assertEqual((alpha / "join-code").read_text(), "")
        # Reinstall the same name with its own panel and a fresh code.
        resp = self.add_node("alpha", PANEL_B, CODE3)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual([p["name"] for p in self.config("gw1")["panels"]],
                         ["gw1", "alpha"])
        self.assertTrue((alpha / "node-credential.json").exists())
        self.assertEqual((alpha / "usage-history.txt").read_text(), "kept\n")
        self.assertEqual((alpha / "join-code").read_text(), "")

    def test_backup_join_codes_scrubbed_and_backups_pruned(self):
        inst = self.srv.root / "opt/rmd-node-gw1"
        backups = inst / "backups"
        # Old backups leaking a join code in every place it can hide.
        for prefix in ("pre-connection", "pre-uninstall"):
            for n in range(5):
                old = backups / f"{prefix}-alpha-2020010{n}-000000-{n}"
                write(old / "panel-join-code", CODE2 + "\n", 0o600)
                write(old / "node.env",
                      f"WPDNS_NODE_JOIN_CODE={CODE2}\n", 0o600)
                write(old / "node.json",
                      json.dumps({"join_code": CODE2}), 0o600)
                os.utime(old, (1_600_000_000 + n, 1_600_000_000 + n))
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        resp = self.srv.run(["uninstall", "--gateway", "gw1", "--name",
                             "alpha", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        for prefix in ("pre-connection", "pre-uninstall"):
            kept = sorted(backups.glob(prefix + "-*"))
            self.assertLessEqual(len(kept), 3, prefix)
            self.assertTrue(kept, prefix)
        for path in backups.rglob("*"):
            if path.is_file():
                self.assertNotIn(
                    CODE2, path.read_text(encoding="utf-8", errors="ignore"),
                    str(path))

    def test_reinstall_gateway_preserves_all_connections(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        before = self.config("gw1")["panels"]
        resp = self.srv.run(["install", "--name", "gw1"],
                            {"RMD_PANEL_URL": "", "RMD_NODE_JOIN_CODE": ""})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        manifest = (self.srv.root / "opt/rmd-node-gw1/.rmd-node-instance"
                    ).read_text(encoding="utf-8")
        self.assertIn("mode=gateway", manifest)
        self.assertEqual(self.config("gw1")["panels"], before)

    def test_join_existing_connection_uses_its_own_panel(self):
        self.assertEqual(self.add_node("alpha", PANEL_B, CODE2).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-gw1"
        # Simulate a connection whose join never completed.
        (inst / "data/panels/alpha/node-credential.json").unlink()
        (inst / "data/panels/alpha/status.json").unlink()
        resp = self.srv.run(["join", "--name", "alpha"],
                            {"RMD_NODE_JOIN_CODE": CODE3,
                             "RMD_PANEL_URL": ""})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn(PANEL_B, resp.stdout)
        panels = {p["name"]: p for p in self.config("gw1")["panels"]}
        self.assertEqual(panels["alpha"]["panel_url"], PANEL_B)
        self.assertTrue(
            (inst / "data/panels/alpha/node-credential.json").exists())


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
        credential_before = (inst / "data/panels/node1/node-credential.json").read_bytes()
        # New release binary differs; first start after update fails.
        write(self.srv.fake_binary, '#!/bin/sh\necho "rmd-node fake 2.0.0"\n')
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("برگشت", resp.stdout + resp.stderr)
        self.assertEqual((inst / "bin/rmd-node").read_text(encoding="utf-8"),
                         old_binary)
        self.assertEqual((inst / "data/panels/node1/node-credential.json").read_bytes(),
                         credential_before)
        self.assertTrue((self.srv.root / "opt/rmd-node-node2").exists())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service", "rmd-node-node1-update.path"])
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())

    def test_update_daemon_reload_failure_rolls_back_previous_active(self):
        inst = self.srv.root / "opt/rmd-node-node1"
        old_binary = (inst / "bin/rmd-node").read_text(encoding="utf-8")
        old_config = self.config("node1")
        credential_before = (
            inst / "data/panels/node1/node-credential.json").read_bytes()
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))
        write(self.srv.fake_binary, '#!/bin/sh\necho "rmd-node fake 2.0.0"\n')
        # daemon-reload keeps failing: rollback must still restore the
        # previous binary/config and bring the previous service back.
        self.srv.fail_daemon_reload(always=True)
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        self.assertIn("daemon-reload", out)
        self.assertIn("برگشت", out)
        self.assertIn("فعال است", out)
        self.assertEqual((inst / "bin/rmd-node").read_text(encoding="utf-8"),
                         old_binary)
        self.assertEqual(self.config("node1"), old_config)
        self.assertEqual(
            (inst / "data/panels/node1/node-credential.json").read_bytes(),
            credential_before)
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))
        self.assertTrue((self.srv.root / "opt/rmd-node-node2").exists())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service", "rmd-node-node1-update.service",
                   "rmd-node-node1-update.path"])

    def test_uninstall_keep_data_then_reinstall_same_name(self):
        inst = self.srv.root / "opt/rmd-node-node1"
        instance_id = self.config("node1")["instance_id"]
        credential_before = (
            inst / "data/panels/node1/node-credential.json").read_bytes()
        # A stale backup leaking the join code must be scrubbed too.
        stale = inst / "backups/pre-connection-node1-20200101-000000-1"
        write(stale / "panel-join-code", CODE + "\n", 0o600)
        write(stale / "node.env", f"WPDNS_NODE_JOIN_CODE={CODE}\n", 0o600)
        resp = self.srv.run(["uninstall", "--name", "node1",
                             "--keep-data", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse((inst / ".rmd-node-instance").exists())
        self.assertTrue((inst / ".rmd-node-keep-data").exists())
        self.assertFalse((self.srv.root /
                          "etc/systemd/system/rmd-node-node1.service").exists())
        self.assertFalse(self.srv.unit_active("rmd-node-node1.service"))
        self.assertEqual((stale / "panel-join-code").read_text(), "")
        self.assertNotIn(CODE, (stale / "node.env").read_text())
        # Gone from list, but reinstalling the same name reuses its data.
        resp = self.srv.run(["list"])
        self.assertNotIn("node1 |", resp.stdout)
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertTrue((inst / ".rmd-node-instance").exists())
        self.assertFalse((inst / ".rmd-node-keep-data").exists())
        self.assertEqual(self.config("node1")["instance_id"], instance_id)
        self.assertEqual(
            (inst / "data/panels/node1/node-credential.json").read_bytes(),
            credential_before)
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))
        self.assertTrue((self.srv.root / "opt/rmd-node-node2").exists())

    def test_uninstall_keep_data_purge_then_reinstall_same_name(self):
        resp = self.srv.run(["uninstall", "--name", "node1",
                             "--keep-data", "--purge", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse((self.srv.state / "users/rmd-node-node1").exists())
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertTrue((self.srv.state / "users/rmd-node-node1").exists())
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))

    def _keep_data_uninstall_node1(self):
        inst = self.srv.root / "opt/rmd-node-node1"
        credential_before = (
            inst / "data/panels/node1/node-credential.json").read_bytes()
        resp = self.srv.run(["uninstall", "--name", "node1",
                             "--keep-data", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertTrue((inst / ".rmd-node-keep-data").exists())
        self.assertFalse((inst / ".rmd-node-instance").exists())
        return inst, credential_before

    def _assert_keep_data_rollback(self, inst, credential_before):
        # Failed reinstall after uninstall --keep-data must return to
        # exactly the kept-data state: marker + data back, and no ghost
        # instance (manifest/unit/etc/update units without a service,
        # or the deleted service resurrected).
        self.assertTrue((inst / ".rmd-node-keep-data").exists())
        self.assertFalse((inst / ".rmd-node-instance").exists())
        systemd = self.srv.root / "etc/systemd/system"
        for unit in ("rmd-node-node1.service",
                     "rmd-node-node1-update.service",
                     "rmd-node-node1-update.path"):
            self.assertFalse((systemd / unit).exists(), unit)
            self.assertFalse(self.srv.unit_active(unit), unit)
            self.assertFalse(
                (self.srv.state / "units" / f"{unit}.enabled").exists(),
                unit)
        self.assertFalse((self.srv.root / "etc/rmd-node-node1").exists())
        self.assertEqual(
            (inst / "data/panels/node1/node-credential.json").read_bytes(),
            credential_before)
        self.assertTrue((self.srv.root / "opt/rmd-node-node2").exists())

    def _reinstall_node1_ok(self, inst):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertTrue((inst / ".rmd-node-instance").exists())
        self.assertFalse((inst / ".rmd-node-keep-data").exists())
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))

    def test_keep_data_reinstall_daemon_reload_failure_rolls_back(self):
        inst, credential_before = self._keep_data_uninstall_node1()
        self.srv.fail_daemon_reload(always=True)
        resp = self.install("node1", IP1)
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("سرویس حذف‌شده برنگشت", resp.stdout + resp.stderr)
        self._assert_keep_data_rollback(inst, credential_before)
        # The marker still works: retrying the same name reinstalls.
        (self.srv.state / "fail-daemon-reload").unlink()
        self._reinstall_node1_ok(inst)

    def test_keep_data_reinstall_restart_failure_rolls_back(self):
        inst, credential_before = self._keep_data_uninstall_node1()
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.install("node1", IP1)
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("سرویس حذف‌شده برنگشت", resp.stdout + resp.stderr)
        self._assert_keep_data_rollback(inst, credential_before)
        self._reinstall_node1_ok(inst)

    def test_keep_data_reinstall_cert_failure_rolls_back(self):
        inst, credential_before = self._keep_data_uninstall_node1()
        (inst / "certs/node.crt").unlink()
        (inst / "certs/node.key").unlink()
        write(self.srv.bin / "openssl",
              "#!/bin/sh\n"
              'if [ "$1" = rand ]; then echo abcdef0123; exit 0; fi\n'
              "exit 1\n")
        resp = self.install("node1", IP1)
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("سرویس حذف‌شده برنگشت", resp.stdout + resp.stderr)
        self._assert_keep_data_rollback(inst, credential_before)
        (self.srv.bin / "openssl").unlink()
        self._reinstall_node1_ok(inst)

    def test_update_rollback_removes_fresh_update_units_and_helper(self):
        # Old install predating update units/helper: a failed update
        # must not leave the freshly written ones behind.
        inst = self.srv.root / "opt/rmd-node-node1"
        old_binary = (inst / "bin/rmd-node").read_text(encoding="utf-8")
        systemd = self.srv.root / "etc/systemd/system"
        (systemd / "rmd-node-node1-update.service").unlink()
        (systemd / "rmd-node-node1-update.path").unlink()
        helper = self.srv.root / "etc/rmd-node-node1/apply-staged-update.sh"
        helper.unlink()
        write(self.srv.fake_binary, '#!/bin/sh\necho "rmd-node fake 2.0.0"\n')
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual((inst / "bin/rmd-node").read_text(encoding="utf-8"),
                         old_binary)
        self.assertTrue((systemd / "rmd-node-node1.service").exists())
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))
        self.assertFalse(
            (systemd / "rmd-node-node1-update.service").exists())
        self.assertFalse((systemd / "rmd-node-node1-update.path").exists())
        self.assertFalse(helper.exists())
        self.assertFalse(
            self.srv.unit_active("rmd-node-node1-update.path"))
        self.assertFalse(
            (self.srv.state / "units"
             / "rmd-node-node1-update.path.enabled").exists())
        # etc/env existed before and stay.
        self.assertTrue(
            (self.srv.root / "etc/rmd-node-node1/node.env").exists())

    def test_update_rollback_restores_previous_update_units_and_helper(self):
        systemd = self.srv.root / "etc/systemd/system"
        helper = self.srv.root / "etc/rmd-node-node1/apply-staged-update.sh"
        write(systemd / "rmd-node-node1-update.service",
              "old-update-unit\n", 0o644)
        write(systemd / "rmd-node-node1-update.path",
              "old-update-path\n", 0o644)
        write(helper, "old-helper\n", 0o755)
        write(self.srv.fake_binary, '#!/bin/sh\necho "rmd-node fake 2.0.0"\n')
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.srv.run(["update", "--name", "node1"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertEqual(
            (systemd / "rmd-node-node1-update.service")
            .read_text(encoding="utf-8"), "old-update-unit\n")
        self.assertEqual(
            (systemd / "rmd-node-node1-update.path")
            .read_text(encoding="utf-8"), "old-update-path\n")
        self.assertEqual(helper.read_text(encoding="utf-8"), "old-helper\n")
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))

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
                          "staged_at": int(time.time())}))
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
        self.assertIn("سرویس کاربر نهایی آن نود فعال نیست", resp.stdout)
        for needle in FORBIDDEN:
            self.assertNotIn(needle, resp.stdout + resp.stderr, needle)
        # After admin approval the agent reports serving=true.
        write(self.srv.root / "opt/rmd-node-node1/data/panels/node1/status.json",
              '{"state":"serving","enabled":true,"serving":true,'
              '"joined":true}\n', 0o600)
        resp = self.srv.run(["status", "--name", "node1"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("سرویس کاربر نهایی فعال است", resp.stdout)



class ReinstallTest(InstallerTestCase):
    """reinstall: fresh binary/service/files, same identity.

    The buyer command must never ask for or consume a new join code,
    never create a new panel registration (so remaining time, quota,
    usage and users panel-side cannot change), preserve every
    connection of the instance, stop untouched on a foreign port
    conflict, and roll back binary/config/data when the new service
    does not come up healthy.
    """

    INSTALL_CMD = ("curl -fsSL https://github.com/RMDxRambod/RMD-Panel"
                   "/releases/latest/download/install-rmd-node.sh"
                   " | sudo bash -s -- install")
    REINSTALL_CMD = ("curl -fsSL https://github.com/RMDxRambod/RMD-Panel"
                     "/releases/latest/download/install-rmd-node.sh"
                     " | sudo bash -s -- reinstall")

    def test_reinstall_without_installed_node_shows_initial_install(self):
        before = self.srv.snapshot()
        resp = self.srv.run(["reinstall"])
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        self.assertIn("هیچ نود نصب‌شده‌ای روی این سرور پیدا نشد", out)
        self.assertIn("اول نصب اولیه", out)
        self.assertIn(self.INSTALL_CMD, out)
        self.assertEqual(before, self.srv.snapshot())
        resp = self.srv.run(["reinstall", "--name", "ghost"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("نود نصب‌شده‌ای با نام «ghost»", resp.stderr)
        self.assertIn(self.INSTALL_CMD, resp.stderr)
        self.assertEqual(before, self.srv.snapshot())
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable", "enable"):
            self.assertNotIn(f"systemctl {verb}", log)

    def test_reinstall_auto_discovers_and_preserves_identity_no_code(self):
        # Node name is not node1: reinstall without --name must find
        # the one installed instance by itself.
        resp = self.install("alpha", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.srv.root / "opt/rmd-node-alpha"
        cfg_before = self.config("alpha")
        credential_before = (
            inst / "data/panels/alpha/node-credential.json").read_bytes()
        cert_before = (inst / "certs/node.crt").read_bytes()
        key_before = (inst / "certs/node.key").read_bytes()
        write(inst / "data/usage-marker.txt", "usage-kept\n", 0o600)
        write(inst / "data/panels/alpha/tenants-marker.txt",
              "tenants-kept\n", 0o600)
        # Broken files the buyer is reinstalling over: garbage binary,
        # missing units. Identity/data stay.
        write(inst / "bin/rmd-node", "garbage-not-a-binary\n", 0o755)
        (self.srv.root /
         "etc/systemd/system/rmd-node-alpha.service").unlink()
        (self.srv.root /
         "etc/systemd/system/rmd-node-alpha-update.service").unlink()
        foreign_before = self.srv.foreign_snapshot()
        self.srv.clear_systemctl_log()
        # A fresh code/panel in the environment must be ignored, never
        # consumed and never turned into a new registration.
        resp = self.srv.run(["reinstall"],
                            {"RMD_NODE_JOIN_CODE": CODE2,
                             "RMD_PANEL_URL": PANEL_B})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("نصب مجدد نمونهٔ «alpha» تمام شد", out)
        self.assertIn("زمان باقی‌مانده دست نخورد", out)
        self.assertIn("کد اتصال تازه لازم نبود", out)
        self.assertIn("تأیید دوباره در پنل لازم نیست", out)
        self.assertNotIn(CODE2, out)
        self.assertNotIn(FAKE_CREDENTIAL, out)
        cfg_after = self.config("alpha")
        self.assertEqual(cfg_after["instance_id"],
                         cfg_before["instance_id"])
        self.assertEqual(cfg_after["panels"], cfg_before["panels"])
        self.assertEqual(cfg_after["panels"][0]["panel_url"], PANEL_A)
        self.assertEqual(
            (inst / "data/panels/alpha/node-credential.json").read_bytes(),
            credential_before)
        self.assertEqual((inst / "certs/node.crt").read_bytes(),
                         cert_before)
        self.assertEqual((inst / "certs/node.key").read_bytes(), key_before)
        self.assertEqual((inst / "data/usage-marker.txt").read_text(),
                         "usage-kept\n")
        self.assertEqual(
            (inst / "data/panels/alpha/tenants-marker.txt").read_text(),
            "tenants-kept\n")
        # Binary and units are fresh and healthy again.
        self.assertEqual((inst / "bin/rmd-node").read_bytes(),
                         self.srv.fake_binary.read_bytes())
        self.assertTrue((self.srv.root /
                         "etc/systemd/system/rmd-node-alpha.service"
                         ).exists())
        self.assertTrue(self.srv.unit_active("rmd-node-alpha.service"))
        join_code = inst / "data/panels/alpha/join-code"
        if join_code.exists():
            self.assertNotIn(CODE2, join_code.read_text())
        # The data snapshot is operation-scoped: no copy of the
        # credential is left behind in backups after success.
        self.assertEqual(
            list((inst / "backups").glob(".reinstall-data*")), [])
        for path in (inst / "backups").rglob("*"):
            if path.is_file():
                self.assertNotIn(
                    FAKE_CREDENTIAL,
                    path.read_text(encoding="utf-8", errors="ignore"),
                    str(path))
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-alpha.service",
                   "rmd-node-alpha-update.service",
                   "rmd-node-alpha-update.path"])

    def test_reinstall_gateway_preserves_all_connections(self):
        resp = self.install("gw1", IP1, mode="gateway")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        for name, panel, code in (("alpha", PANEL_B, CODE2),
                                  ("beta", PANEL_C, CODE3)):
            resp = self.install(name, IP1, mode=None, panel=panel,
                                code=code)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.srv.root / "opt/rmd-node-gw1"
        panels_before = self.config("gw1")["panels"]
        self.assertEqual([p["name"] for p in panels_before],
                         ["gw1", "alpha", "beta"])
        credentials_before = {
            name: (inst / f"data/panels/{name}/node-credential.json"
                   ).read_bytes()
            for name in ("gw1", "alpha", "beta")}
        instance_id = self.config("gw1")["instance_id"]
        # The gateway's own listeners on 53/80/443 are not a conflict.
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("rmd-node",pid=901,fd=7))',
            f'tcp LISTEN 0 4096 {IP1}:80 0.0.0.0:* users:(("rmd-node",pid=901,fd=8))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("rmd-node",pid=901,fd=9))',
        ])
        write(self.srv.root / "proc/901/cgroup",
              "0::/system.slice/rmd-node-gw1.service\n", 0o644)
        foreign_before = self.srv.foreign_snapshot()
        self.srv.clear_systemctl_log()
        # Naming one connection reinstalls the whole gateway instance
        # and preserves every connection; no new entry is created.
        resp = self.srv.run(["reinstall", "--name", "alpha"],
                            {"RMD_NODE_JOIN_CODE": CODE,
                             "RMD_PANEL_URL": PANEL_A})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("در اختیار همین نمونه است", out)
        self.assertIn("نصب مجدد نمونهٔ «gw1» تمام شد", out)
        self.assertNotIn(FAKE_CREDENTIAL, out)
        self.assertEqual(self.config("gw1")["panels"], panels_before)
        self.assertEqual(self.config("gw1")["instance_id"], instance_id)
        for name, credential in credentials_before.items():
            self.assertEqual(
                (inst / f"data/panels/{name}/node-credential.json"
                 ).read_bytes(), credential, name)
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-gw1.service", "rmd-node-gw1-update.service",
                   "rmd-node-gw1-update.path"])

    def test_reinstall_health_failure_rolls_back(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg_before = self.config("node1")
        old_binary = (inst / "bin/rmd-node").read_bytes()
        credential_before = (
            inst / "data/panels/node1/node-credential.json").read_bytes()
        write(inst / "data/panels/node1/usage-marker.txt",
              "usage-kept\n", 0o600)
        write(inst / "data/panels/node1/status.json",
              '{"state":"serving","marker":"before"}\n', 0o600)
        foreign_before = self.srv.foreign_snapshot()
        self.srv.clear_systemctl_log()
        # New release binary; the new service fails to start, so the
        # previous binary/config/data must come back and stay up.
        write(self.srv.fake_binary, '#!/bin/sh\necho "rmd-node fake 2.0.0"\n')
        self.srv.fail_next_start("rmd-node-node1.service")
        resp = self.srv.run(["reinstall"],
                            {"RMD_NODE_JOIN_CODE": "",
                             "RMD_PANEL_URL": ""})
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        self.assertIn("برگشت", out)
        self.assertNotIn("نصب مجدد نمونهٔ «node1» تمام شد", out)
        self.assertEqual((inst / "bin/rmd-node").read_bytes(), old_binary)
        self.assertEqual(self.config("node1"), cfg_before)
        self.assertEqual(
            (inst / "data/panels/node1/node-credential.json").read_bytes(),
            credential_before)
        self.assertEqual(
            (inst / "data/panels/node1/usage-marker.txt").read_text(),
            "usage-kept\n")
        self.assertIn('"marker":"before"',
                      (inst / "data/panels/node1/status.json").read_text())
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))
        self.assertEqual(
            list((inst / "backups").glob(".reinstall-data*")), [])
        for path in (inst / "backups").rglob("*"):
            if path.is_file():
                self.assertNotIn(
                    FAKE_CREDENTIAL,
                    path.read_text(encoding="utf-8", errors="ignore"),
                    str(path))
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-node1.service",
                   "rmd-node-node1-update.service",
                   "rmd-node-node1-update.path"])

    def test_reinstall_foreign_port_conflict_stops_untouched(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        # Sanaei/xray took 53/443 on the node IP while it was down:
        # reinstall must stop before any change and touch nothing.
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("xray",pid=111,fd=7))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("xray",pid=111,fd=9))',
        ])
        before = self.srv.snapshot()
        self.srv.clear_systemctl_log()
        resp = self.srv.run(["reinstall"])
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("تعارض پورت", out)
        self.assertIn("نصب مجدد انجام نشد", out)
        self.assertIn("زمان باقی‌ماندهٔ نود دست نخورد", out)
        self.assertEqual(before, self.srv.snapshot())
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable", "enable"):
            self.assertNotIn(f"systemctl {verb}", log)

    def test_reinstall_multiple_instances_clear_choice(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        self.srv.set_listeners([])
        resp = self.install("node2", IP2, panel=PANEL_B, code=CODE2)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst1 = self.srv.root / "opt/rmd-node-node1"
        write(inst1 / "bin/rmd-node", "node1-untouched\n", 0o755)
        node2_id = self.config("node2")["instance_id"]
        node2_credential = (
            self.srv.root /
            "opt/rmd-node-node2/data/panels/node2/node-credential.json"
        ).read_bytes()
        before = self.srv.snapshot()
        self.srv.clear_systemctl_log()
        resp = self.srv.run(["reinstall"])
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        self.assertIn("چند نمونهٔ نود", out)
        self.assertIn("reinstall --name node1", out)
        self.assertIn("reinstall --name node2", out)
        self.assertEqual(before, self.srv.snapshot())
        # Choosing one instance reinstalls only that one.
        resp = self.srv.run(["reinstall", "--name", "node2"],
                            {"RMD_NODE_JOIN_CODE": "",
                             "RMD_PANEL_URL": ""})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual(self.config("node2")["instance_id"], node2_id)
        self.assertEqual(
            (self.srv.root /
             "opt/rmd-node-node2/data/panels/node2/node-credential.json"
             ).read_bytes(), node2_credential)
        self.assertEqual((inst1 / "bin/rmd-node").read_text(),
                         "node1-untouched\n")

    def test_reinstall_keep_data_restores_service_without_code(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.srv.root / "opt/rmd-node-node1"
        instance_id = self.config("node1")["instance_id"]
        credential_before = (
            inst / "data/panels/node1/node-credential.json").read_bytes()
        resp = self.srv.run(["uninstall", "--name", "node1",
                             "--keep-data", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertFalse((self.srv.root /
                          "etc/systemd/system/rmd-node-node1.service"
                          ).exists())
        resp = self.srv.run(["reinstall"],
                            {"RMD_NODE_JOIN_CODE": CODE2,
                             "RMD_PANEL_URL": PANEL_B})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("نصب مجدد نمونهٔ «node1» تمام شد", out)
        self.assertNotIn(CODE2, out)
        self.assertTrue((inst / ".rmd-node-instance").exists())
        self.assertFalse((inst / ".rmd-node-keep-data").exists())
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))
        self.assertEqual(self.config("node1")["instance_id"], instance_id)
        self.assertEqual(
            (inst / "data/panels/node1/node-credential.json").read_bytes(),
            credential_before)

    def test_reinstall_not_connected_creates_no_join(self):
        resp = self.install("node1", IP1, code="")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        inst = self.srv.root / "opt/rmd-node-node1"
        panels_before = self.config("node1")["panels"]
        self.assertFalse(
            (inst / "data/panels/node1/node-credential.json").exists())
        resp = self.srv.run(["reinstall"],
                            {"RMD_NODE_JOIN_CODE": CODE2,
                             "RMD_PANEL_URL": PANEL_B})
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("هنوز به هیچ پنلی وصل نیست", out)
        self.assertIn("اتصال یا کد تازه نمی‌سازد", out)
        self.assertNotIn(CODE2, out)
        self.assertEqual(self.config("node1")["panels"], panels_before)
        self.assertFalse(
            (inst / "data/panels/node1/node-credential.json").exists())
        self.assertFalse(self.srv.unit_active("rmd-node-node1.service"))

    def test_reinstall_dry_run_settings_guard_and_help(self):
        resp = self.install("node1", IP1)
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        before = self.srv.snapshot()
        self.srv.clear_systemctl_log()
        resp = self.srv.run(["reinstall", "--dry-run"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("dry-run", resp.stdout)
        self.assertIn("قابل نصب مجدد است", resp.stdout)
        self.assertEqual(before, self.srv.snapshot())
        # Settings-changing options are refused, nothing changes.
        resp = self.srv.run(["reinstall", "--ip", IP2])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("تنظیمات نود", resp.stderr)
        self.assertEqual(before, self.srv.snapshot())
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable", "enable"):
            self.assertNotIn(f"systemctl {verb}", log)
        resp = self.srv.run(["--help"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn(self.REINSTALL_CMD, resp.stdout)
        self.assertIn("زمان باقی‌مانده دست", resp.stdout)
        self.assertIn("کد اتصال تازه لازم نیست", resp.stdout)


class ReinstallNewTokenTest(InstallerTestCase):
    """reinstall token modes: default keeps the old token; the
    explicit --new-token rotates every approved connection of the
    instance (same identity/time), and a failed issuance rolls the
    whole reinstall back to the old node with the old token."""

    def credential(self, instance, panel):
        return (self.srv.root / f"opt/rmd-node-{instance}"
                f"/data/panels/{panel}/node-credential.json").read_bytes()

    def run_pty(self, args, inputs):
        """Run in a real pseudo-terminal; inputs are raw byte chunks
        (b"1\n", b"\x04" for EOF) written to the terminal."""
        import fcntl, pty, select, termios
        env = dict(os.environ)
        env["PATH"] = f"{self.srv.bin}:{env['PATH']}"
        env["RMD_NODE_ROOT"] = str(self.srv.root)
        env["RMD_NODE_TEST_BINARY"] = str(self.srv.fake_binary)
        env["RMD_NODE_HEALTH_STABLE"] = "1"
        env["RMD_NODE_JOIN_WAIT_SECONDS"] = "0"
        env["TMPDIR"] = str(self.srv.tmpdir)
        env.pop("RMD_PANEL_URL", None)
        env.pop("RMD_NODE_JOIN_CODE", None)
        env.pop("RMD_NODE_JOIN_TOKEN", None)
        master, slave = pty.openpty()
        def preexec():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        proc = subprocess.Popen(
            ["bash", str(SCRIPT)] + args,
            stdin=slave, stdout=slave, stderr=slave, env=env,
            close_fds=True, preexec_fn=preexec)
        os.close(slave)
        for chunk in inputs:
            os.write(master, chunk)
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
        return proc.returncode, out.decode("utf-8", "replace")

    def test_interactive_reinstall_choice_one_keeps_old_token(self):
        self.assertEqual(self.install("alpha", IP1).returncode, 0)
        before = self.credential("alpha", "alpha")
        cfg_before = self.config("alpha")
        rc, out = self.run_pty(
            ["reinstall", "--name", "alpha"], [b"1\n"])
        self.assertEqual(rc, 0, out)
        self.assertIn("1) نصب مجدد با همان توکن قبلی", out)
        self.assertIn("2) نصب مجدد با توکن جدید", out)
        self.assertIn("همان توکن قبلی نگه داشته شد", out)
        self.assertEqual(self.credential("alpha", "alpha"), before)
        self.assertEqual(self.config("alpha")["instance_id"],
                         cfg_before["instance_id"])

    def test_interactive_reinstall_choice_two_new_token(self):
        self.assertEqual(self.install("alpha", IP1).returncode, 0)
        cfg_before = self.config("alpha")
        # Persian digit ۲ must work too.
        rc, out = self.run_pty(
            ["reinstall", "--name", "alpha"], ["۲\n".encode()])
        self.assertEqual(rc, 0, out)
        self.assertIn("1) نصب مجدد با همان توکن قبلی", out)
        self.assertIn("2) نصب مجدد با توکن جدید", out)
        self.assertIn("توکن جدید صادر", out)
        self.assertIn("توکن قبلی باطل شد", out)
        self.assertIn("زمان باقی‌مانده دست نخورد", out)
        cred = json.loads(self.credential("alpha", "alpha"))
        self.assertEqual(cred["credential"], "fake-new-credential-alpha")
        self.assertEqual(self.config("alpha")["instance_id"],
                         cfg_before["instance_id"])
        self.assertEqual(self.config("alpha")["panels"],
                         cfg_before["panels"])

    def test_interactive_reinstall_invalid_and_eof_untouched(self):
        self.assertEqual(self.install("alpha", IP1).returncode, 0)
        before = self.srv.snapshot()
        credential_before = self.credential("alpha", "alpha")
        for inputs in ([b"3\n"], [b"\n"], [b"\x04"]):
            rc, out = self.run_pty(
                ["reinstall", "--name", "alpha"], inputs)
            self.assertNotEqual(rc, 0, out)
            self.assertIn("1) نصب مجدد با همان توکن قبلی", out)
            self.assertIn("2) نصب مجدد با توکن جدید", out)
            self.assertIn("گزینهٔ معتبری انتخاب نشد", out)
            self.assertIn("نصب مجدد انجام نشد", out)
            self.assertIn("نود قبلی سالم ماند", out)
            self.assertEqual(before, self.srv.snapshot())
            self.assertEqual(self.credential("alpha", "alpha"),
                             credential_before)

    def test_default_reinstall_keeps_old_token(self):
        self.assertEqual(self.install("alpha", IP1).returncode, 0)
        before = self.credential("alpha", "alpha")
        resp = self.srv.run(["reinstall", "--name", "alpha", "--yes"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("همان توکن قبلی نگه داشته شد", out)
        self.assertEqual(self.credential("alpha", "alpha"), before)

    def test_new_token_rotates_preserves_identity_and_data(self):
        self.assertEqual(self.install("alpha", IP1).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-alpha"
        cfg_before = self.config("alpha")
        write(inst / "data/panels/alpha/usage-marker.txt",
              "usage-kept\n", 0o600)
        foreign_before = self.srv.foreign_snapshot()
        self.srv.clear_systemctl_log()
        # Exact bot form: non-interactive, no stdin.
        resp = self.srv.run(
            ["reinstall", "--name", "alpha", "--yes", "--new-token"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("توکن جدید صادر", out)
        self.assertIn("توکن قبلی باطل شد", out)
        self.assertIn("زمان باقی‌مانده دست نخورد", out)
        self.assertIn("تأیید دوباره در پنل لازم نیست", out)
        self.assertNotIn(FAKE_CREDENTIAL, out)
        self.assertNotIn("fake-new-credential", out)
        cred = json.loads(self.credential("alpha", "alpha"))
        self.assertEqual(cred["credential"], "fake-new-credential-alpha")
        self.assertEqual(cred["node_id"], "alpha")
        cfg_after = self.config("alpha")
        self.assertEqual(cfg_after["instance_id"], cfg_before["instance_id"])
        self.assertEqual(cfg_after["panels"], cfg_before["panels"])
        self.assertEqual(
            (inst / "data/panels/alpha/usage-marker.txt").read_text(),
            "usage-kept\n")
        self.assertTrue(self.srv.unit_active("rmd-node-alpha.service"))
        self.assertEqual(
            list((inst / "backups").glob(".reinstall-data*")), [])
        for path in (inst / "backups").rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn(FAKE_CREDENTIAL, text, str(path))
                self.assertNotIn("fake-new-credential", text, str(path))
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())
        self.srv.assert_only_own_service_calls(
            self, ["rmd-node-alpha.service",
                   "rmd-node-alpha-update.service",
                   "rmd-node-alpha-update.path"])

    def test_new_token_failure_rolls_back_to_old_node_and_token(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        inst = self.srv.root / "opt/rmd-node-node1"
        cfg_before = self.config("node1")
        old_binary = (inst / "bin/rmd-node").read_bytes()
        credential_before = self.credential("node1", "node1")
        write(inst / "data/panels/node1/usage-marker.txt",
              "usage-kept\n", 0o600)
        foreign_before = self.srv.foreign_snapshot()
        # A newer release binary exists, but token issuance fails:
        # binary/config/data/token must all come back, service up.
        write(self.srv.fake_binary,
              self.srv.fake_binary.read_text(encoding="utf-8")
              + "# newer release\n")
        write(self.srv.state / "rotate-fail", "1\n", 0o644)
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        self.assertNotEqual(resp.returncode, 0)
        out = resp.stdout + resp.stderr
        self.assertIn("صدور توکن جدید ناموفق بود", out)
        self.assertIn("توکن قبلی", out)
        self.assertIn("قفل نشد", out)
        self.assertNotIn("نصب مجدد نمونهٔ «node1» تمام شد", out)
        self.assertNotIn(FAKE_CREDENTIAL, out)
        self.assertEqual((inst / "bin/rmd-node").read_bytes(), old_binary)
        self.assertEqual(self.config("node1"), cfg_before)
        self.assertEqual(self.credential("node1", "node1"),
                         credential_before)
        self.assertEqual(
            (inst / "data/panels/node1/usage-marker.txt").read_text(),
            "usage-kept\n")
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))
        self.assertEqual(
            list((inst / "backups").glob(".reinstall-data*")), [])
        self.assertEqual(foreign_before, self.srv.foreign_snapshot())
        # Not locked out: the same command succeeds once issuance works.
        (self.srv.state / "rotate-fail").unlink()
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertEqual(
            json.loads(self.credential("node1", "node1"))["credential"],
            "fake-new-credential-node1")

    def test_new_token_gateway_rotates_all_connections(self):
        self.assertEqual(
            self.install("gw1", IP1, mode="gateway").returncode, 0)
        for name, panel, code in (("alpha", PANEL_B, CODE2),
                                  ("beta", PANEL_C, CODE3)):
            resp = self.install(name, IP1, mode=None, panel=panel,
                                code=code)
            self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        panels_before = self.config("gw1")["panels"]
        instance_id = self.config("gw1")["instance_id"]
        resp = self.srv.run(
            ["reinstall", "--name", "alpha", "--yes", "--new-token"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("نصب مجدد نمونهٔ «gw1» تمام شد", out)
        self.assertNotIn(FAKE_CREDENTIAL, out)
        self.assertNotIn("fake-new-credential", out)
        self.assertEqual(self.config("gw1")["panels"], panels_before)
        self.assertEqual(self.config("gw1")["instance_id"], instance_id)
        for name in ("gw1", "alpha", "beta"):
            self.assertEqual(
                json.loads(self.credential("gw1", name))["credential"],
                f"fake-new-credential-{name}", name)
        self.assertTrue(self.srv.unit_active("rmd-node-gw1.service"))

    def test_new_token_unverified_keeps_new_token_and_service(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        write(self.srv.state / "rotate-unverified", "1\n", 0o644)
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("تأیید نهایی چرخش", out)
        self.assertEqual(
            json.loads(self.credential("node1", "node1"))["credential"],
            "fake-new-credential-node1")
        self.assertTrue(self.srv.unit_active("rmd-node-node1.service"))

    def test_new_token_guards_dry_run_wrong_command_not_joined(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        before = self.srv.snapshot()
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token",
             "--dry-run"])
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        self.assertIn("هیچ توکنی صادر یا باطل نشد", resp.stdout)
        self.assertEqual(before, self.srv.snapshot())
        resp = self.srv.run(["install", "--name", "node1", "--new-token"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("--new-token فقط در نصب مجدد", resp.stderr)
        self.assertEqual(before, self.srv.snapshot())

    def test_new_token_not_joined_refused_untouched(self):
        resp = self.install("node1", IP1, code="")
        self.assertEqual(resp.returncode, 0, resp.stdout + resp.stderr)
        cfg_before = self.config("node1")
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        self.assertNotEqual(resp.returncode, 0)
        self.assertIn("اتصال تأییدشده‌ای ندارد", resp.stderr)
        self.assertEqual(self.config("node1"), cfg_before)
        self.assertFalse(
            (self.srv.root / "opt/rmd-node-node1/data/panels/node1"
             "/node-credential.json").exists())

    def test_new_token_foreign_port_conflict_stops_untouched(self):
        self.assertEqual(self.install("node1", IP1).returncode, 0)
        credential_before = self.credential("node1", "node1")
        self.srv.set_listeners([
            f'tcp LISTEN 0 4096 {IP1}:443 0.0.0.0:* users:(("xray",pid=111,fd=7))',
            f'tcp LISTEN 0 4096 {IP1}:80 0.0.0.0:* users:(("xray",pid=111,fd=8))',
            f'udp UNCONN 0 0 {IP1}:53 0.0.0.0:* users:(("xray",pid=111,fd=9))',
        ])
        before = self.srv.snapshot()
        self.srv.clear_systemctl_log()
        resp = self.srv.run(
            ["reinstall", "--name", "node1", "--yes", "--new-token"])
        self.assertEqual(resp.returncode, 2, resp.stdout + resp.stderr)
        out = resp.stdout + resp.stderr
        self.assertIn("تعارض پورت", out)
        self.assertIn("هیچ توکنی صادر یا باطل نشد", out)
        self.assertIn("--new-token", out)
        self.assertEqual(before, self.srv.snapshot())
        self.assertEqual(self.credential("node1", "node1"),
                         credential_before)
        log = self.srv.systemctl_log()
        for verb in ("stop", "restart", "start", "disable", "enable"):
            self.assertNotIn(f"systemctl {verb}", log)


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
        self.assertIn("سرویس کاربر نهایی این نود فعال نیست", out)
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
        self.assertIn("هنوز به پنل خودش وصل نشده", resp.stdout + resp.stderr)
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
                         "opt/rmd-node-node2/data/panels/node2/node-credential.json"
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
