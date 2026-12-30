#!/usr/bin/env python3
"""Round 58: the panel installer replaced EVERY /etc/resolv.conf
symlink with a public-resolver file, clobbering healthy
NetworkManager/resolvconf/operator setups, and freed port 53
even when the built-in node was off.

Now: a usable resolv.conf is left untouched, a broken one is
repointed at systemd-resolved's upstream file, and a public
resolver is written only when no usable upstream exists. With
the default node off and no drop-in of ours present, the host
resolver is not touched at all.

Run with ``python3 tests/scripts/test_round58_resolver.py``.
"""

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
PANEL = ROOT / "scripts" / "install-rmd-panel.sh"


def extract(text, name):
    match = re.search(r"(%s\(\) \{.*?\n\})\n" % name, text, re.S)
    assert match, "%s not found in installer" % name
    return match.group(1)


class ResolverRepairTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = PANEL.read_text(encoding="utf-8")
        cls.functions = (
            "atomic_replace() { mv -f \"$1\" \"$2\"; }\n"
            + extract(text, "resolv_conf_usable") + "\n"
            + extract(text, "panel_resolver_repair") + "\n")

    def repair(self, td, resolv_setup, upstream_content):
        """Run panel_resolver_repair in a sandbox dir.

        resolv_setup: ("symlink", target_content) |
                      ("dangling",) | ("file", content) | ("absent",)
        upstream_content: str or None (absent).
        Returns (action, resolv_path).
        """
        td = Path(td)
        upstream = td / "upstream-resolv.conf"
        if upstream_content is not None:
            upstream.write_text(upstream_content)
        resolv = td / "resolv.conf"
        kind = resolv_setup[0]
        if kind == "symlink":
            target = td / "link-target.conf"
            target.write_text(resolv_setup[1])
            resolv.symlink_to(target)
        elif kind == "dangling":
            resolv.symlink_to(td / "does-not-exist.conf")
        elif kind == "file":
            resolv.write_text(resolv_setup[1])
        script = (
            self.functions
            + 'panel_resolver_repair "$1" "$2" || exit 3\n'
            + 'printf "%s\\n" "${PANEL_RESOLVER_ACTION}"\n')
        resp = subprocess.run(
            ["bash", "-c", script, "bash", str(resolv), str(upstream)],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(resp.returncode, 0, resp.stderr)
        return resp.stdout.strip(), resolv, upstream

    def test_healthy_symlink_kept_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            action, resolv, _ = self.repair(
                td, ("symlink", "nameserver 192.168.1.1\n"),
                "nameserver 10.0.0.1\n")
            self.assertEqual(action, "kept")
            self.assertTrue(resolv.is_symlink())
            self.assertEqual(resolv.read_text(),
                             "nameserver 192.168.1.1\n")

    def test_valid_regular_file_kept(self):
        with tempfile.TemporaryDirectory() as td:
            action, resolv, _ = self.repair(
                td, ("file", "# operator\nnameserver 9.9.9.9\n"),
                "nameserver 10.0.0.1\n")
            self.assertEqual(action, "kept")
            self.assertFalse(resolv.is_symlink())
            self.assertEqual(resolv.read_text(),
                             "# operator\nnameserver 9.9.9.9\n")

    def test_stub_symlink_repointed_to_upstream_no_public(self):
        with tempfile.TemporaryDirectory() as td:
            action, resolv, upstream = self.repair(
                td, ("symlink", "nameserver 127.0.0.53\n"
                                "options edns0 trust-ad\n"),
                "nameserver 10.0.0.1\nnameserver 10.0.0.2\n")
            self.assertEqual(action, "upstream")
            self.assertTrue(resolv.is_symlink())
            self.assertEqual(os.readlink(resolv), str(upstream))
            self.assertNotIn("1.1.1.1", resolv.read_text())

    def test_dangling_and_missing_repointed_to_upstream(self):
        for setup in (("dangling",), ("absent",)):
            with tempfile.TemporaryDirectory() as td:
                action, resolv, upstream = self.repair(
                    td, setup, "nameserver 10.0.0.1\n")
                self.assertEqual(action, "upstream", setup)
                self.assertEqual(os.readlink(resolv), str(upstream))

    def test_public_only_when_no_usable_upstream(self):
        for upstream in (None, "", "# no servers\n",
                         "nameserver 127.0.0.53\n"):
            with tempfile.TemporaryDirectory() as td:
                action, resolv, _ = self.repair(
                    td, ("symlink", "nameserver 127.0.0.53\n"),
                    upstream)
                self.assertEqual(action, "public", repr(upstream))
                self.assertFalse(resolv.is_symlink())
                self.assertIn("nameserver 1.1.1.1",
                              resolv.read_text())


class ResolverStaticTest(unittest.TestCase):
    def test_panel_installer_skips_takeover_when_node_off(self):
        text = PANEL.read_text(encoding="utf-8")
        # The gate: default node off + no drop-in of ours ->
        # host resolver untouched (healthy stub symlink kept).
        self.assertIn('_resolver_takeover=0', text)
        self.assertIn('panel_default_node_state)" = "off"', text)
        self.assertIn(
            "panel_resolver_repair /etc/resolv.conf", text)
        # The old every-symlink-is-broken rule is gone.
        self.assertNotIn(
            'if [ -L /etc/resolv.conf ] || [ ! -f /etc/resolv.conf ]',
            text)

    def test_legacy_installers_guard_public_resolver(self):
        for name in ("install.sh", "install-offline.sh"):
            text = (ROOT / "scripts" / name).read_text(
                encoding="utf-8")
            self.assertIn("_resolv_usable /etc/resolv.conf", text,
                          name)
            # The healthy check must come before any public
            # nameserver write.
            self.assertLess(
                text.index("_resolv_usable /etc/resolv.conf"),
                text.index("nameserver 1.1.1.1"), name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
