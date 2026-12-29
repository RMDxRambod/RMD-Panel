#!/usr/bin/env python3
"""Round 48 regressions: node firewall relay ports, helper
/run locks after reboot, NAT forwarding text.

1. The installer runs ensure-firewall on EVERY install shape
   (the old --disable-extra-ports skip left 53/80/443 closed)
   and reports the exact rule list the binary persisted.
2. The root helper unit creates /run/ufw.lock and
   /run/xtables.lock unsandboxed (ExecStartPre=+) before its
   mount namespace is set up, so after a reboot (tmpfs /run,
   lock files absent, "-" ReadWritePaths entries ignored)
   ufw/iptables can still take their locks.
3. NAT texts name 853/8443 and the game relay ports, and
   only 53/80/443 under --disable-extra-ports.
Lorena's install command stays byte-identical.
"""
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = (ROOT / "scripts/install-rmd-node.sh").read_text(encoding="utf-8")


def extract_function(text, name):
    start = text.index(f"\n{name}() {{") + 1
    end = text.index("\n}\n", start) + 3
    return text[start:end]


def bash(script, env=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run(["/bin/bash", "-c", script],
                          capture_output=True, text=True,
                          timeout=30, env=full)


class FirewallStepTest(unittest.TestCase):
    def test_ensure_firewall_runs_on_every_shape(self):
        # No disable-extra skip in front of ensure-firewall.
        self.assertNotIn('FW_OUTCOME="disabled"', SRC)
        step = SRC[SRC.index("write_update_units\n    # Round 24/48"):]
        step = step[:step.index("local should_start=0")]
        self.assertIn("node ensure-firewall", step)
        self.assertNotIn('DISABLE_EXTRA}" = "1"', step)
        # Exact persisted rule list is reported, not a claim.
        self.assertIn('"rules"', step)
        self.assertIn("FW_RULES", step)

    def test_summary_names_provider_and_nat_ports(self):
        self.assertIn("فایروال ارائه‌دهنده و فوروارد NAT", SRC)
        self.assertIn("nat_forward_text", SRC)


class HelperRunLocksTest(unittest.TestCase):
    def test_execstartpre_creates_run_locks_unsandboxed(self):
        self.assertIn(
            "ExecStartPre=+/bin/sh -c "
            "': >>/run/ufw.lock && : >>/run/xtables.lock'", SRC)
        # The writable binds stay for the sandboxed main run.
        self.assertIn("-/run/xtables.lock -/run/ufw.lock", SRC)

    def test_lock_creation_command_works(self):
        # The exact shell shape creates missing files and is
        # idempotent on existing ones (no truncation).
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            a, b = f"{td}/ufw.lock", f"{td}/xtables.lock"
            cmd = f": >>{a} && : >>{b}"
            self.assertEqual(bash(cmd).returncode, 0)
            Path(a).write_text("held")
            self.assertEqual(bash(cmd).returncode, 0)
            self.assertEqual(Path(a).read_text(), "held")


class NatTextTest(unittest.TestCase):
    def test_nat_forward_text_both_shapes(self):
        fn = extract_function(SRC, "nat_forward_text")
        out = bash(fn + '\nDISABLE_EXTRA=0; nat_forward_text')
        self.assertEqual(out.returncode, 0, out.stderr)
        for want in ("53 (UDP/TCP)", "80/443", "853/8443",
                     "5222/5223/2099/8393"):
            self.assertIn(want, out.stdout)
        out = bash(fn + '\nDISABLE_EXTRA=1; nat_forward_text')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("53 (UDP/TCP) و 80/443", out.stdout)
        self.assertNotIn("853", out.stdout)

    def test_nat_messages_use_the_helper(self):
        self.assertIn("روی روتر/NAT پورت‌های $(nat_forward_text)",
                      SRC)
        self.assertNotIn("و 53/80/443 را فوروارد کنید", SRC)


class LorenaCommandTest(unittest.TestCase):
    def test_lorena_install_command_unchanged(self):
        self.assertIn(
            "curl -fsSL https://github.com/RMDxRambod/RMD-Panel/"
            "releases/latest/download/install-rmd-node.sh | "
            "sudo bash -s -- install", SRC)


if __name__ == "__main__":
    unittest.main()
