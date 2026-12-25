#!/usr/bin/env python3
"""Round 13 regression tests (installer/node/update/backup)."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def run_bash(script, env=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run(["bash", "-c", script], capture_output=True,
                          text=True, env=full, timeout=60)


def extract_funcs(text, names):
    out = ""
    for name in names:
        start = text.index(name + "()")
        out += text[start:text.index("\n}\n", start) + 3]
    return out


class NodeIdentityTests(unittest.TestCase):
    def test_valid_name_and_instance_paths_guard(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = extract_funcs(text, ("valid_name", "instance_paths"))
        script = f"""
die() {{ echo "DIE:$*" >&2; exit 3; }}
ROOT=""
{funcs}
valid_name node1 || exit 1
valid_name '../etc' && exit 2
valid_name 'a b' && exit 4
instance_paths node1
[ "$INST_DIR" = "/opt/rmd-node-node1" ] || exit 5
instance_paths '../evil'
"""
        proc = run_bash(script)
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)

    def test_json_escape_and_identity_validation(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = extract_funcs(text, (
            "valid_ipv4", "valid_domain", "json_escape",
            "valid_instance_id", "validate_identity_fields"))
        script = f"""
die() {{ echo "DIE:$*" >&2; exit 3; }}
{funcs}
printf '%s' "$(json_escape 'a"b\\c')"
echo
BIND_IP=203.0.113.10 PUBLIC_IP="" DOMAIN=node.example.com INSTANCE_ID=abc-1
validate_identity_fields || exit 1
( BIND_IP='1.2.3.4";evil' validate_identity_fields ) 2>/dev/null && exit 2
( BIND_IP=203.0.113.10 DOMAIN='bad_domain!' validate_identity_fields ) 2>/dev/null && exit 4
( BIND_IP=203.0.113.10 DOMAIN="" INSTANCE_ID='x";y' validate_identity_fields ) 2>/dev/null && exit 5
exit 0
"""
        proc = run_bash(script)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.strip(), 'a\\"b\\\\c')

    def test_no_fixed_new_files_and_symlink_guards(self):
        text = read("scripts/install-rmd-node.sh")
        for fn in ("write_node_config", "write_manifest"):
            body = extract_funcs(text, (fn,))
            self.assertIn("mktemp", body, fn)
            self.assertNotIn("}.new", body, fn)
        self.assertIn("assert_instance_tree_safe", text)
        self.assertIn("run_instance_binary", text)
        self.assertIn("--exclude='*/panel-join-code'", text)

    def test_watcher_started_after_lock_release(self):
        text = read("scripts/install-rmd-node.sh")
        install = text[text.index("cmd_install()"):]
        rel = install.index("release_installer_lock")
        start = install.index("systemctl start", rel)
        self.assertLess(rel, start)


class ReleaseConsistencyTests(unittest.TestCase):
    def test_tag_pinned_download_both_installers(self):
        for rel in ("scripts/install-rmd-node.sh",
                    "scripts/install-rmd-panel.sh"):
            text = read(rel)
            self.assertIn('RELEASE_TAG=""', text, rel)
            self.assertIn("releases/download/", text, rel)


class PanelHelperQueueTests(unittest.TestCase):
    def test_spill_slots_no_swap(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn(".update-request.queued.${n}", text)
        self.assertNotIn(".update-request.swap", text)

    def test_resolver_self_heal_and_acme_layout(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn('${INSTALL_DIR}/certs/acme/ip-cert-status.json',
                      text)
        self.assertIn("127.0.0.53", text)


class RestoreTests(unittest.TestCase):
    def test_mask_before_stop_and_cap(self):
        for rel in ("scripts/restore.sh",
                    "offline-bundle/scripts/restore.sh"):
            text = read(rel)
            self.assertIn("MAX_BYTES = 16 * 1024**3", text, rel)
            self.assertLess(text.index("'systemctl', 'mask'"),
                            text.index("'systemctl', 'stop'"), rel)
            self.assertIn("'systemctl', 'unmask'", text, rel)


class RmdCliTests(unittest.TestCase):
    def test_node_status_bad_types_and_huge_join_code(self):
        text = read("scripts/rmd.sh")
        funcs = extract_funcs(text, ("node_status_lines",))
        with tempfile.TemporaryDirectory() as td:
            inst = Path(td) / "rmd-node-node1"
            (inst / "data" / "panels" / "node1").mkdir(parents=True)
            (inst / "node.json").write_text(json.dumps({
                "panels": [{"name": "node1",
                            "panel_url": "https://panel.example.com"}],
                "heartbeat_interval_sec": "bad",
                "data_dir": 42,
            }))
            (inst / "data" / "status.json").write_text(json.dumps({
                "updated_at": "bad", "panels": "bad"}))
            (inst / "data" / "panels" / "node1" / "join-code"
             ).write_text("x" * 5_000_000)
            proc = run_bash(f'OPT_DIR="{td}"\n{funcs}\nnode_status_lines')
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertIn("node1", proc.stdout)

    def test_ip_cert_status_panel_layout(self):
        self.assertIn("$PANEL_DIR/certs/acme/ip-cert-status.json",
                      read("scripts/rmd.sh"))


class LegacyInstallerTests(unittest.TestCase):
    def test_valid_ipv4(self):
        text = read("scripts/install.sh")
        funcs = extract_funcs(text, ("valid_ipv4",))
        proc = run_bash(f"""
{funcs}
valid_ipv4 203.0.113.10 || exit 1
valid_ipv4 '<html>' && exit 2
valid_ipv4 999.1.1.1 && exit 3
valid_ipv4 127.0.0.1 && exit 4
exit 0
""")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_config_0600_and_credential_verify(self):
        for rel in ("scripts/install.sh", "scripts/install-offline.sh",
                    "offline-bundle/install.sh"):
            text = read(rel)
            self.assertIn('install -m 600 "${FRESH_CONFIG_SOURCE}"',
                          text, rel)
            self.assertIn("GENERATED_API_KEY", text, rel)

    def test_ssl_issue_trap_and_dest_dir(self):
        for rel in ("scripts/ssl_issue.sh",
                    "offline-bundle/scripts/ssl_issue.sh"):
            text = read(rel)
            self.assertIn("trap 'exit 130' INT", text, rel)
            self.assertIn("trap 'exit 143' TERM", text, rel)

    def test_uninstall_recheck_and_resolv_mode(self):
        for rel in ("scripts/uninstall.sh",
                    "offline-bundle/scripts/uninstall.sh"):
            text = read(rel)
            self.assertIn("started again during uninstall", text, rel)
            self.assertIn('chmod 644 "${_resolv_tmp}"', text, rel)

    def test_update_staging_space(self):
        text = read("scripts/update.sh")
        self.assertIn("STAGING_NEED_KB", text)
        self.assertIn('df -Pk "$INSTALL_DIR"', text)


if __name__ == "__main__":
    unittest.main()
