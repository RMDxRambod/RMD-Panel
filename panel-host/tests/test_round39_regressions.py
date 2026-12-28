# -*- coding: utf-8 -*-
"""Round 39 update-path hardening regressions."""
import io, json, os, sys, tempfile, unittest, urllib.error
from unittest import mock
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as master

class FakeResp(io.BytesIO):
    headers={}
    def __enter__(self): return self
    def __exit__(self,*e): self.close(); return False

class Round39Test(unittest.TestCase):
    def test_safe_url_rejects_credentials_and_port(self):
        self.assertTrue(master._safe_update_url("https://github.com/a/b"))
        self.assertTrue(master._safe_update_url("https://github.com:443/a"))
        self.assertFalse(master._safe_update_url("https://user:pass@github.com/a"))
        self.assertFalse(master._safe_update_url("https://github.com:8443/a"))
        self.assertFalse(master._safe_update_url("https://github.com:bad/a"))

    def test_fallback_rejects_bad_version(self):
        def opener(url):
            if "api.github.com" in url: raise urllib.error.URLError("x")
            return FakeResp(json.dumps({"version":"9.9"}).encode())
        with mock.patch.object(master.time,"sleep",lambda *_:None):
            self.assertIsNone(master.fetch_panel_update(opener=opener))

    def test_mutex_no_fcntl_busy_not_unlocked(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"lock")
            open(path+".mutex.excl","w").close()
            real_import=__import__
            def fake_import(name,*a,**k):
                if name=="fcntl": raise ImportError(name)
                return real_import(name,*a,**k)
            with mock.patch("builtins.__import__",fake_import):
                with self.assertRaises(master._UpdateBusy):
                    with master._update_takeover_mutex(path,timeout=0.01):
                        pass
            self.assertTrue(os.path.exists(path+".mutex.excl"))

    def test_rollback_kick_periodic_sync_inline(self):
        class Cfg(dict): pass
        class App: cfg={"periodic_sync":True}
        app=App(); conn=mock.Mock(); app.db=lambda:conn
        with mock.patch.object(master,"rollback_panel_update",return_value=(True,"ok")), mock.patch.object(master,"_store_update_result") as store:
            self.assertEqual(master._kick_panel_rollback(app),(True,"ok"))
            store.assert_called_once()

if __name__=="__main__": unittest.main()
