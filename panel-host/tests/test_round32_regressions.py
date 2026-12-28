# -*- coding: utf-8 -*-
"""Round 32 audit regressions.

1. Host mini-app sessions are bound to the bot token that
   authenticated their initData: rotating the token kills live
   sessions at once (parity with the server panel, round 30).
2. Update-zip extraction re-checks traversal AFTER stripping
   the prefix: "panel-host//tmp/x" must not escape staging.
3. Secret-key mint race: a worker that saw ENOENT just before
   the winner linked the complete key retries and reads it,
   instead of raising the spurious "broken link" error.
"""
import io
import os
import sys
import tempfile
import types
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import test_miniapp as _miniapp_harness  # noqa: E402


class MiniAppTokenRotationTest(unittest.TestCase):
    # Reuse the mini-app harness without re-running its suite.
    setUp = _miniapp_harness.MiniAppTest.setUp
    auth = _miniapp_harness.MiniAppTest.auth
    session = _miniapp_harness.MiniAppTest.session
    api = _miniapp_harness.MiniAppTest.api

    def test_session_dies_on_bot_token_rotation(self):
        headers = self.session(111)
        self.assertEqual(
            self.api(headers, "bootstrap")["status"], 200)
        conn = self.conn()
        master.set_setting(
            conn, "bot_token_enc",
            master.encrypt_secret(self.panel_app, "999:new-token"))
        conn.commit()
        conn.close()
        self.assertEqual(
            self.api(headers, "bootstrap")["status"], 401)
        # Fresh login with the new token still works.
        headers2 = self.session(111, token="999:new-token")
        self.assertEqual(
            self.api(headers2, "bootstrap")["status"], 200)


class UpdateZipSlipTest(unittest.TestCase):
    def test_double_slash_prefix_cannot_escape_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            staging = os.path.join(tmp, "staging")
            os.makedirs(staging)
            escaped = os.path.join(tmp, "escaped.txt")
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("panel-host//" + escaped.lstrip("/"),
                            "pwned")
                zf.writestr("panel-host/app.py", "# ok\n")
                zf.writestr("panel-host/../evil.txt", "pwned")
            master._extract_update_zip(
                buf.getvalue(), staging,
                strip_prefix="panel-host/")
            self.assertFalse(os.path.exists(escaped))
            self.assertFalse(
                os.path.exists(os.path.join(tmp, "evil.txt")))
            self.assertTrue(
                os.path.exists(os.path.join(staging, "app.py")))


class SecretMintRaceTest(unittest.TestCase):
    def test_enoent_then_linked_key_is_read_not_raised(self):
        with tempfile.TemporaryDirectory() as tmp:
            key_path = os.path.join(tmp, "bot-secret.key")
            app = types.SimpleNamespace(cfg={
                "bot_secret_key": "",
                "bot_secret_key_file": key_path,
                "db_path": os.path.join(tmp, "panel.db")})
            real_open = open
            state = {"calls": 0}

            def flaky_open(path, mode="r", *args, **kwargs):
                if os.path.abspath(str(path)) == key_path \
                        and "b" in mode:
                    state["calls"] += 1
                    if state["calls"] == 1:
                        # Winner links the complete key between
                        # our open() ENOENT and the lexists check.
                        with real_open(key_path, "wb") as fh:
                            fh.write(b"k" * 64)
                        raise FileNotFoundError(path)
                return real_open(path, mode, *args, **kwargs)

            import builtins
            builtins.open = flaky_open
            try:
                material = master._secret_material(app)
            finally:
                builtins.open = real_open
            self.assertEqual(len(material), 32)
            self.assertGreaterEqual(state["calls"], 2)


if __name__ == "__main__":
    unittest.main()
