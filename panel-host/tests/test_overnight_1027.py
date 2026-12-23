import pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
class T(unittest.TestCase):
 def test_miniapp_tables_current(self):
  s=(ROOT/'app.py').read_text(); self.assertIn('"miniapp_sessions", "miniapp_idempotency"',s)
 def test_persian_digits_and_pay_retry(self):
  s=(ROOT/'miniapp.py').read_text(); self.assertIn('const digits=',s); self.assertIn('btn.disabled=false',s)
if __name__=='__main__': unittest.main()
