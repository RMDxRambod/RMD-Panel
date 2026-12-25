#!/usr/bin/env python3
"""Round 12 regression tests (script side).

Bugs: panel operation guard left 35min after early manual
install failure, systemd quoting killing the node watcher on
a spaced data_dir, sequential placeholder substitution
corrupting META, comma/brace in data_dir truncated by the
config splitter, custom data_dir left behind on connection
delete, rollback default-node marker root:root 0600, helper
.processing orphan with no resume.
"""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def run(cmd, env=None, timeout=60, stdin=None):
    full = dict(os.environ)
    full.update(env or {})
    return subprocess.run(cmd, capture_output=True, text=True,
                          env=full, timeout=timeout, input=stdin)


def extract_funcs(text, names):
    out = ""
    for name in names:
        start = text.index(name + "()")
        out += text[start:text.index("\n}\n", start) + 3]
    return out


class PanelGuardEarlyFailureTests(unittest.TestCase):
    def test_guard_lifted_on_early_exit_newer_guard_survives(self):
        text = read("scripts/install-rmd-panel.sh")
        funcs = extract_funcs(text, (
            "secure_lock_open",
            "cleanup", "with_operation_guard_lock",
            "_clear_operation_guard_locked",
            "clear_operation_guard_if_unchanged",
            "acquire_shell_operation_guard",
            "_acquire_shell_operation_guard_locked",
            "run_txn_rollback"))
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            script = f"""
INSTALL_DIR="{td}"
TMP_BIN=""
TXN_ARMED=0
OPERATION_GUARD_SNAPSHOT=""
OPERATION_GUARD_ACQUIRED=0
{funcs}
trap cleanup EXIT
acquire_shell_operation_guard
[ -f "{td}/.update-operation.json" ] || exit 9
exit 1
"""
            proc = run(["bash", "-c", script])
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertFalse((td / ".update-operation.json").exists(),
                             "guard left behind after early failure")
            # A newer operation's guard (different bytes) survives.
            # Replace only the final exit (the extracted
            # lock helper contains its own "exit 1").
            head, _, tail = script.rpartition("exit 1")
            script2 = head + (
                f"printf '%s' '{{\"action\":\"update\",\"started_at\":1}}' "
                f"> \"{td}/.update-operation.json\"\nexit 1")
            proc = run(["bash", "-c", script2])
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertTrue((td / ".update-operation.json").exists(),
                            "newer guard wrongly deleted")


class NodeSystemdEscapeTests(unittest.TestCase):
    def test_escape_and_systemd_analyze(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = extract_funcs(text, ("systemd_escape_path",))
        proc = run(["bash", "-c", funcs +
                    'systemd_escape_path "/opt/rmd-node-a/data dir/100%/update-staged.json"'])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        escaped = proc.stdout.strip()
        self.assertEqual(
            escaped,
            r"/opt/rmd-node-a/data\x20dir/100%%/update-staged.json")
        if not shutil.which("systemd-analyze"):
            self.skipTest("systemd-analyze unavailable")
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "x.service").write_text(
                "[Unit]\nDescription=x\n[Service]\nType=oneshot\n"
                "ExecStart=/bin/true\n")
            (td / "x.path").write_text(
                "[Unit]\nDescription=x\n[Path]\n"
                f"PathExists={escaped}\nPathChanged={escaped}\n"
                "Unit=x.service\n[Install]\nWantedBy=multi-user.target\n")
            proc = run(["systemd-analyze", "verify", str(td / "x.path")])
            self.assertEqual(proc.returncode, 0,
                             proc.stdout + proc.stderr)
            self.assertNotIn("not absolute", proc.stdout + proc.stderr)
            # The old quoted form is refused by systemd.
            (td / "x.path").write_text(
                "[Unit]\nDescription=x\n[Path]\n"
                'PathExists="/opt/rmd-node-a/data dir/update-staged.json"\n'
                "Unit=x.service\n[Install]\nWantedBy=multi-user.target\n")
            proc = run(["systemd-analyze", "verify", str(td / "x.path")])
            self.assertNotEqual(proc.returncode, 0)


class NodePlaceholderTests(unittest.TestCase):
    def test_single_pass_no_rescan(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = extract_funcs(text, ("replace_placeholders",))
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            helper = td / "helper"
            helper.write_text("DIR=__DIR__\nMETA=__META__\nNAME=__NAME__\n")
            meta = "/opt/rmd-node-a/tenants/__DIR__/__NAME__/update-staged.json"
            script = funcs + f"""
replace_placeholders "{helper}" \
  "__META__" "$(printf '%q' '{meta}')" \
  "__DIR__" "/opt/rmd-node-a" \
  "__NAME__" "acme"
cat "{helper}"
"""
            proc = run(["bash", "-c", script])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("__DIR__/__NAME__", proc.stdout,
                          "META path rewritten by later substitutions")
            self.assertIn("DIR=/opt/rmd-node-a", proc.stdout)
            self.assertIn("NAME=acme", proc.stdout)
        # write_update_units uses the single-pass form.
        block = text[text.index("write_update_units()"):]
        block = block[:block.index("write_manifest()")]
        self.assertIn("replace_placeholders", block)
        self.assertNotIn('replace_placeholder "${INST_UPDATE_HELPER}',
                         block)


class NodeJsonSplitTests(unittest.TestCase):
    def test_comma_brace_in_data_dir_not_truncated(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = extract_funcs(text, ("json_split",))
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            cfg = td / "node.json"
            cfg.write_text(
                '{"name":"a","data_dir":"/opt/rmd-node-a/tenants/ac,me{x}",'
                '"panels":[{"name":"acme",'
                '"panel_url":"https://p.example.com/?a=1,b=2",'
                '"data_dir":"/opt/rmd-node-a/tenants/ac,me{x}",'
                '"join_code_file":"/opt/rmd-node-a/tenants/ac,me{x}/join-code"}]}')
            proc = run(["bash", "-c", funcs + f'json_split "{cfg}"'])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn('"/opt/rmd-node-a/tenants/ac,me{x}"', proc.stdout)
            self.assertIn('"https://p.example.com/?a=1,b=2"', proc.stdout)
            # Structural tokens still split.
            lines = [ln.strip() for ln in proc.stdout.splitlines()]
            self.assertIn("{", lines)
            self.assertIn("}", lines)
            self.assertIn('"panels":[', lines)
            self.assertIn("]", lines)
        # No naive sed splitter remains.
        self.assertNotIn("s/,/", text)


class NodeDeleteConnectionTests(unittest.TestCase):
    def test_custom_data_dir_removable_rules(self):
        text = read("scripts/install-rmd-node.sh")
        funcs = extract_funcs(text, ("connection_data_dir_removable",))
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            inst = td / "opt" / "rmd-node-gw"
            for rel in ("tenants/acme", "data/panels/acme", "data",
                        "bin", "tenants", "tenants/other"):
                (inst / rel).mkdir(parents=True, exist_ok=True)
            outside = td / "elsewhere"
            outside.mkdir()
            script = f"""
INST_DIR="{inst}"
PANEL_NAMES=("other")
PANEL_DATA_DIRS=("{inst}/tenants/other")
PANEL_JOIN_FILES=("{inst}/tenants/other/join-code")
config_fs_path() {{ printf '%s' "$1"; }}
instance_data_fs_dir() {{ printf '%s/data' "{inst}"; }}
{funcs}
check() {{ if connection_data_dir_removable "$1"; then echo "$2=yes"; else echo "$2=no"; fi; }}
check "{inst}/tenants/acme" custom
check "{inst}/data/panels/acme" canonical
check "{inst}/data" shared_data
check "{inst}/bin" bin
check "{inst}/tenants" ancestor_of_keeper
check "{outside}" outside
"""
            proc = run(["bash", "-c", script])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            out = proc.stdout
            self.assertIn("custom=yes", out)
            self.assertIn("canonical=yes", out)
            self.assertIn("shared_data=no", out)
            self.assertIn("bin=no", out)
            self.assertIn("ancestor_of_keeper=no", out)
            self.assertIn("outside=no", out)


class PanelRollbackMarkerTests(unittest.TestCase):
    def test_marker_chowned_to_service_user(self):
        text = read("scripts/install-rmd-panel.sh")
        # Both installer rollback loops (rescue + backup restore)
        # chown the marker, not only config.json.
        self.assertGreaterEqual(
            text.count('"${INSTALL_DIR}/default-node.desired" 2>/dev/null'),
            2)


class PanelHelperResumeTests(unittest.TestCase):
    def extract_helper(self, td):
        text = read("scripts/install-rmd-panel.sh")
        start = text.index("<<'HELPER'\n") + len("<<'HELPER'\n")
        end = text.index("\nHELPER\n", start)
        helper = text[start:end]
        helper = helper.replace("/opt/rmd-panel", str(td / "install"))
        helper = helper.replace("/etc/rmd-panel", str(td / "etc"))
        helper = helper.replace("/run/lock/rmd-panel-install.lock",
                                str(td / "lock"))
        path = td / "apply-update.sh"
        path.write_text(helper)
        return path

    def test_orphaned_processing_resumed(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "install").mkdir()
            (td / "etc").mkdir()
            helper = self.extract_helper(td)
            # Claimed request left by a killed helper; unknown
            # action so fail() parks it as .failed. Before the
            # fix the helper exited 0 and left .processing.
            (td / "etc" / ".update-request.processing").write_text(
                '{"action":"bogus","tag":""}\n')
            (td / "install" / ".update-operation.json").write_text(
                '{"action":"update","started_at":1}\n')
            proc = run(["bash", str(helper)])
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertFalse(
                (td / "etc" / ".update-request.processing").exists())
            self.assertTrue(
                (td / "etc" / ".update-request.failed").exists(),
                "orphaned claim was not resumed")
            self.assertFalse(
                (td / "install" / ".update-operation.json").exists(),
                "guard not lifted after resumed failure")

    def test_newer_request_queues_behind_resume(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "install").mkdir()
            (td / "etc").mkdir()
            helper = self.extract_helper(td)
            (td / "etc" / ".update-request.processing").write_text(
                '{"action":"bogus","tag":""}\n')
            (td / "install" / ".update-request.json").write_text(
                '{"action":"rollback","tag":""}\n')
            proc = run(["bash", str(helper)])
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            # Resumed (older) request ran first and failed; the
            # newer request is restored for the watcher.
            restored = td / "install" / ".update-request.json"
            self.assertTrue(restored.exists())
            self.assertIn("rollback", restored.read_text())
            self.assertFalse((td / "etc" / ".update-request.queued").exists())

    def test_path_unit_watches_processing(self):
        text = read("scripts/install-rmd-panel.sh")
        self.assertIn(
            "PathExists=${ENV_DIR}/.update-request.processing", text)


if __name__ == "__main__":
    unittest.main()
