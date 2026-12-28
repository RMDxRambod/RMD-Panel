# -*- coding: utf-8 -*-
"""Round-12 regressions (3 bugs): update-journal recovery ran
outside _update_lock and could roll back / confirm / rename the
journal while another worker was mid-sync (boot + periodic),
the reseller theme preview leaked the master brand for a
brandless reseller while the real subscription page is neutral,
and the miniapp rendered dead nav tabs before rules acceptance
and dropped focus to <body> after accepting."""

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import app as master  # noqa: E402
import miniapp  # noqa: E402
from test_panel_host import Client, login, make_client  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_800_000_000


def source(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


class Round12Base(unittest.TestCase):
    def setUp(self):
        self.clock = [NOW]
        self.client = make_client(
            self, now_fn=lambda: self.clock[0])
        login(self.client)
        self.panel = self.client.app.panel_app
        self.tmp = tempfile.mkdtemp(prefix="rmd-round12-")
        self.addCleanup(shutil.rmtree, self.tmp,
                        ignore_errors=True)

    def conn(self):
        return self.panel.db()

    def journal(self, payload):
        path = master._update_journal_path(self.panel)
        with open(path, "w", encoding="utf-8") as fh:
            if isinstance(payload, str):
                fh.write(payload)
            else:
                json.dump(payload, fh)
        return path

    def install_tree(self, version="9.9.9"):
        install = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(install, "app.py"), "w") as fh:
            fh.write("PANEL_VERSION='%s'\n" % version)
        backup = os.path.join(self.tmp, "backup.zip")
        with zipfile.ZipFile(backup, "w") as zf:
            zf.writestr("app.py", "PANEL_VERSION='1.0.0'\n")
            for name in ("dns_sales.py", "miniapp.py",
                         "gateways.py"):
                zf.writestr(name, "# stub\n")
        return install, backup

    def read(self, path):
        with open(path, encoding="utf-8") as fh:
            return fh.read()


class UpdateJournalLockTest(Round12Base):
    def test_syncing_journal_not_rolled_back_while_update_live(self):
        install, backup = self.install_tree()
        path = self.journal({
            "state": "syncing", "backup_path": backup,
            "install_dir": install, "started_at": NOW})
        conn = self.conn()
        try:
            with master._update_lock(self.panel):
                error = master._recover_update_journal(
                    self.panel, install, conn=conn, startup=True)
                # Deferred, explicitly: journal + tree untouched.
                self.assertIn("در حال انجام", error)
                self.assertTrue(os.path.exists(path))
                self.assertIn("9.9.9", self.read(
                    os.path.join(install, "app.py")))
                # Periodic health check defers the same way.
                with mock.patch.object(
                        master, "__file__",
                        os.path.join(install, "app.py")):
                    error = master._check_pending_update_health(
                        self.panel, conn)
                self.assertIn("در حال انجام", error)
                self.assertTrue(os.path.exists(path))
                self.assertIn("9.9.9", self.read(
                    os.path.join(install, "app.py")))
                # Failed-boot rollback also stands down.
                with mock.patch.object(
                        master, "__file__",
                        os.path.join(install, "app.py")):
                    master._rollback_failed_update_boot(
                        self.panel, conn)
                self.assertTrue(os.path.exists(path))
                self.assertIn("9.9.9", self.read(
                    os.path.join(install, "app.py")))
            # Lock released (updater died): recovery runs again.
            error = master._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertEqual(error, "")
            self.assertIn("1.0.0", self.read(
                os.path.join(install, "app.py")))
        finally:
            conn.close()

    def test_periodic_deadline_rollback_deferred_while_live(self):
        install, backup = self.install_tree()
        path = self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW - 1})
        conn = self.conn()
        try:
            with mock.patch.object(
                    master, "__file__",
                    os.path.join(install, "app.py")), \
                    master._update_lock(self.panel):
                master._check_pending_update_health(
                    self.panel, conn)
                self.assertTrue(os.path.exists(path))
                self.assertIn("9.9.9", self.read(
                    os.path.join(install, "app.py")))
                self.assertNotIn(
                    "9.9.9", master._blacklisted_versions(conn))
            # After the live update ends, the deadline is
            # still enforced by the next periodic run.
            with mock.patch.object(
                    master, "__file__",
                    os.path.join(install, "app.py")):
                master._check_pending_update_health(
                    self.panel, conn)
            self.assertIn("1.0.0", self.read(
                os.path.join(install, "app.py")))
            self.assertIn("9.9.9",
                          master._blacklisted_versions(conn))
        finally:
            conn.close()

    def test_corrupt_journal_not_renamed_while_live(self):
        install, _backup = self.install_tree()
        path = self.journal("{not json")
        conn = self.conn()
        try:
            with mock.patch.object(
                    master, "__file__",
                    os.path.join(install, "app.py")), \
                    master._update_lock(self.panel):
                master._check_pending_update_health(
                    self.panel, conn)
                master._recover_update_journal(
                    self.panel, install, conn=conn, startup=True)
                self.assertTrue(os.path.exists(path))
                self.assertEqual(self.read(path), "{not json")
            error = master._recover_update_journal(
                self.panel, install, conn=conn, startup=True)
            self.assertIn("خراب", error)
            self.assertFalse(os.path.exists(path))
        finally:
            conn.close()

    def test_boot_confirmation_deferred_while_live(self):
        # A worker booting the new version while the applying
        # worker still holds the lock (restart already touched)
        # must not confirm/clear the journal under it.
        path = self.journal({
            "state": "pending_health",
            "version": master.PANEL_VERSION,
            "backup_path": "/nonexistent.zip",
            "install_dir": HERE, "deadline": NOW + 600})
        with master._update_lock(self.panel):
            master.PanelApp({
                "db_path": self.client.db_path,
                "now_fn": lambda: self.clock[0]})
            self.assertTrue(os.path.exists(path))
            conn = self.conn()
            try:
                self.assertNotEqual(
                    master.get_setting(
                        conn, "panel_update_applied_version"),
                    master.PANEL_VERSION)
            finally:
                conn.close()
        # Next boot after the update finishes confirms health.
        master.PanelApp({
            "db_path": self.client.db_path,
            "now_fn": lambda: self.clock[0]})
        self.assertFalse(os.path.exists(path))
        conn = self.conn()
        try:
            self.assertEqual(
                master.get_setting(
                    conn, "panel_update_applied_version"),
                master.PANEL_VERSION)
        finally:
            conn.close()

    def test_apply_and_rollback_recover_inside_the_lock(self):
        # The locked entry points already hold _update_lock;
        # their recovery must still run (not busy-skip past a
        # pending-health journal and start a second update).
        install, backup = self.install_tree()
        self.journal({
            "state": "pending_health", "version": "9.9.9",
            "backup_path": backup, "install_dir": install,
            "deadline": NOW + 600})
        conn = self.conn()
        try:
            with master._update_lock(self.panel):
                ok, message = master._apply_panel_update_locked(
                    self.panel, conn, install_dir=install)
                self.assertFalse(ok)
                # Round 34: automatic restart, never manual.
                self.assertIn("خودکار", message)
                self.assertNotIn("Restart کنید", message)
                ok, message = \
                    master._rollback_panel_update_locked(
                        self.panel, conn, install_dir=install)
                self.assertFalse(ok)
                # Round 34: automatic restart, never manual.
                self.assertIn("خودکار", message)
                self.assertNotIn("Restart کنید", message)
        finally:
            conn.close()


class ResellerPreviewBrandTest(Round12Base):
    def test_brandless_preview_matches_neutral_real_page(self):
        # Reseller with no brand_name: the real subscription
        # page shows name/username, never the master brand;
        # the theme preview must show the same.
        client = make_client(
            self,
            central_url="https://panel.shopone.example",
            reseller_domain="reseller.shopone.example",
            now_fn=lambda: self.clock[0])
        login(client)
        resp = client.post_form("/admin/resellers/new", {
            "username": "shop1", "password": "Reseller-Pass-1",
            "name": "فروشگاه نمونه", "brand_name": "",
            "max_users": "10", "traffic_cap_gb": "100",
            "expires_at_input": "", "allowed_plans": ["gaming"],
            "node_mode": "own", "node_ids": []})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        conn = sqlite3.connect(client.db_path)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT * FROM resellers WHERE username='shop1'"
            ).fetchone()
            self.assertEqual(row["brand_name"], "")
            # Real page brand for this reseller.
            real = master.reseller_brand_name(row) \
                if hasattr(master, "reseller_brand_name") \
                else (row["brand_name"] or row["name"]
                      or row["username"])
        finally:
            conn.close()
        self.assertEqual(real, "فروشگاه نمونه")
        rc = Client(client.app)
        _orig = rc.request
        rc.request = lambda m, p, **kw: _orig(
            m, p, headers={"Host": "reseller.shopone.example"},
            **kw)
        rc.get("/reseller/login")
        resp = rc.post_form("/reseller/login", {
            "username": "shop1", "password": "Reseller-Pass-1"})
        self.assertEqual(resp["status"], 302, resp["body"][:300])
        body = rc.get("/reseller/settings?tab=theme")["body"]
        start = body.index('id="sub-preview"')
        preview = body[start:start + 700]
        self.assertIn("فروشگاه نمونه", preview)
        self.assertNotIn("RMD PANEL", preview)


MINIAPP_HARNESS = r"""
const registry=new Set();const children=new Map();
class El{
 constructor(tag){this.tagName=tag;this.style={};this.attrs={};
  this.className="";this.textContent="";this.value="";
  this.dataset={};this._html="";
  this.classList={contains:c=>this.className.split(/\s+/)
   .includes(c),
   add:c=>{if(!this.classList.contains(c))
    this.className=(this.className+" "+c).trim();},
   remove:c=>{this.className=this.className.split(/\s+/)
    .filter(x=>x&&x!==c).join(" ");},
   toggle:c=>{this.classList.contains(c)?
    this.classList.remove(c):this.classList.add(c);}};}
 getAttribute(k){return k in this.attrs?this.attrs[k]:null;}
 setAttribute(k,v){this.attrs[k]=String(v);}
 addEventListener(){}
 focus(){document.activeElement=this;}
 set innerHTML(html){this._html=String(html);
  for(const old of (children.get(this)||[])){
   registry.delete(old);
   if(document.activeElement===old)
    document.activeElement=document.body;}
  const kids=[];
  const re=/<([a-zA-Z]+)([^>]*)>/g;let m;
  while((m=re.exec(this._html))){
   const el=new El(m[1]);
   const are=/([a-zA-Z-]+)="([^"]*)"/g;let a;
   while((a=are.exec(m[2])))el.attrs[a[1]]=a[2];
   if(el.attrs.id)el.id=el.attrs.id;
   if(el.attrs.class)el.className=el.attrs.class;
   kids.push(el);registry.add(el);}
  children.set(this,kids);}
 get innerHTML(){return this._html;}
}
const fixed={};
for(const id of ["brand","logo","srvPill","srvDot","srvText",
 "view","toast","sheet","sheetBox","nav","mainNav"]){
 const el=new El("div");el.id=id;fixed[id]=el;}
globalThis.window=globalThis;
globalThis.document={
 body:new El("body"),activeElement:null,
 documentElement:{style:{setProperty(){}}},
 getElementById:id=>fixed[id]||null,
 querySelector(sel){
  const m=sel.match(/^\[([a-z-]+)="([^"]*)"\]$/);
  const all=[...Object.values(fixed),...registry];
  if(m)return all.find(e=>e.getAttribute(m[1])===m[2])||null;
  if(sel.startsWith("#"))return fixed[sel.slice(1)]||null;
  return null;},
 querySelectorAll:()=>[],
 contains:el=>el===document.body||
  Object.values(fixed).includes(el)||registry.has(el),
 createElement:tag=>new El(tag),addEventListener(){}};
document.activeElement=document.body;
globalThis.sessionStorage={
 getItem:k=>k.includes("session")?"sess":
  (k.includes("csrf")?"csrf":""),
 setItem(){},removeItem(){}};
window.addEventListener=()=>{};window.scrollTo=()=>{};
let boots=0;
const base={brand:"فروشگاه",appearance:{},server_online:true,
 features:{wallet:false},panel:null,rules:"قانون یک",
 section_banners:{},start_banner:"",trust_channel:{},
 texts:{},wallet:null,subs:[],offers:[],trial_days:0};
globalThis.fetch=async url=>{
 let j={};
 if(url.includes("/status"))j={server_online:true};
 else if(url.includes("rules/accept"))j={ok:true};
 else if(url.includes("bootstrap")){
  boots++;
  j=Object.assign({},base,
   {rules_accepted:boots>1});}
 return {ok:true,json:async()=>j};};
"""

MINIAPP_DRIVER = r"""
;(async()=>{
 const wait=()=>new Promise(r=>setTimeout(r,30));
 const assert=(cond,msg)=>{if(!cond)throw new Error(msg);};
 await wait();await wait();
 assert(data&&data.rules_accepted===false,"rules gate");
 assert($("view").innerHTML.includes("قوانین خرید"),
  "rules rendered");
 assert($("mainNav").style.display==="none",
  "nav hidden before acceptance, got "+
  JSON.stringify($("mainNav").style.display));
 assert(!$("nav").innerHTML.includes("data-nav"),
  "no dead nav tabs before acceptance");
 go("buy");
 assert($("view").innerHTML.includes("قوانین خرید"),
  "go() is a no-op before acceptance");
 const btn=document.querySelector('[id="acceptRulesBtn"]')||
  document.querySelector('[onclick="acceptRules()"]');
 assert(btn,"accept button present");
 btn.focus();
 await acceptRules();await wait();
 assert(data.rules_accepted===true,"accepted");
 assert($("mainNav").style.display!=="none",
  "nav visible after acceptance");
 assert($("nav").innerHTML.includes(
  'class="active" data-nav="home"'),
  "lands on home, not the pre-acceptance dead tab: "+
  $("nav").innerHTML);
 assert(document.activeElement!==document.body,
  "focus not dropped to body after acceptance");
 assert(document.activeElement&&
  document.activeElement.getAttribute("data-nav")==="home",
  "focus lands on the active home tab");
 console.log("MINIAPP-RULES-OK");
 process.exit(0);
})().catch(e=>{console.error("FAIL: "+e.message);
 process.exit(1);});
"""


class MiniappRulesNavFocusTest(unittest.TestCase):
    def test_nav_hidden_and_focus_kept_across_acceptance(self):
        html = miniapp.page_html("main")
        # Nav starts hidden: no dead bar/tabs while loading or
        # before the rules are accepted.
        self.assertIn('<nav id="mainNav" style="display:none">',
                      html)
        self.assertIn('id="acceptRulesBtn"', html)
        node = shutil.which("node")
        if not node:
            self.skipTest("node unavailable")
        scripts = re.findall(r"<script>(.*?)</script>", html,
                             re.S)
        js = MINIAPP_HARNESS + scripts[-1] + MINIAPP_DRIVER
        with tempfile.NamedTemporaryFile(
                "w", suffix=".js", delete=False,
                encoding="utf-8") as fh:
            fh.write(js)
            path = fh.name
        try:
            proc = subprocess.run(
                [node, path], capture_output=True, text=True,
                timeout=30)
        finally:
            os.unlink(path)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        self.assertIn("MINIAPP-RULES-OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
