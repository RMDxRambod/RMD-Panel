# -*- coding: utf-8 -*-
"""Round 30: parser-based theme sanitising + theme/portal audit.

1. sanitize_theme_html runs on html.parser and _clean_theme_css
   on a CSS tokenizer, not regexes. The headline bypass: an
   attribute written immediately after a quoted value with no
   separating space (<img src="x"onerror="...">) is a real
   attribute to a browser but matched none of the old
   [\\s/]name= patterns, so handlers, javascript: URLs,
   external resources and inline styles walked through.
2. Scheme allowlist for theme URLs: file:/blob:/view-source:
   and clickable data: documents (data:image/svg+xml,
   data:text/html) are dropped; mailto/tel and inert data:
   images survive.
3. CSS: image()/cross-fade() string candidates, expression
   with a space, behavior/-moz-binding, and "@import" inside a
   content string (text, kept) are token-level decisions.
4. Caps: a plain .html upload is capped at 1 MB like every
   other import path (it had only the 2 MB transport cap), and
   the per-owner theme count is re-checked under the write
   lock so concurrent imports cannot pass the cap together.
5. Another reseller's custom theme never renders on this
   reseller's portal (brand/tenant isolation pin).
"""
import base64
import os
import sqlite3
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))

import app as master  # noqa: E402


def clean(raw):
    return master.sanitize_theme_html(raw)[0]


class NoSpaceAttributeTest(unittest.TestCase):
    """The regex-era bypass class, now parser-visible."""

    def test_handlers_after_quoted_value(self):
        for raw in (
                '<img src="x"onerror="alert(1)">',
                "<img src='x'onerror='alert(1)'>",
                '<a href="/ok"onclick="alert(1)">x</a>',
                '<details open="x"ontoggle="alert(1)">x</details>',
                '<body title="x"onload="alert(1)">',
                '<svg><animate onbegin=alert(1)></svg>after'):
            out = clean(raw)
            self.assertNotIn("alert(1)", out, raw)
            self.assertNotIn("onerror", out, raw)
            self.assertNotIn("onclick", out, raw)
            self.assertNotIn("ontoggle", out, raw)
            self.assertNotIn("onload", out, raw)
            self.assertNotIn("onbegin", out, raw)

    def test_urls_after_quoted_value(self):
        self.assertNotIn(
            "javascript:",
            clean('<a title="x"href="javascript:alert(1)">c</a>'))
        self.assertNotIn(
            "evil.example",
            clean('<img alt="x"src="https://evil.example/x.png">'))
        self.assertNotIn(
            "evil.example",
            clean('<img src="x"srcset="https://evil.example/x.png 1x">'))
        self.assertNotIn(
            "evil.example",
            clean('<div title="x"style="background:'
                  'url(https://evil.example/x.png)">y</div>'))
        self.assertNotIn(
            "evil.example",
            clean('<body title="x"background='
                  '"https://evil.example/x.png">'))

    def test_healthy_layout_survives(self):
        raw = ('<html lang="fa"><head><style>:root{--bg:#000}'
               '.card{padding:1rem}</style></head><body>'
               '<main class="card"><h1>{{brand_name}}</h1>'
               '<a href="/sub/x?a=1&amp;b=2">ok</a>'
               '<img src="/img.png" alt="لوگو"></main>'
               '</body></html>')
        self.assertEqual(clean(raw), raw)

    def test_idempotent(self):
        raw = ('<html><head><style>a{background:'
               'url(https://evil.example/x.png)}</style></head>'
               '<body><img src="x"onerror="alert(1)">'
               '<a href="javascript:alert(1)">x</a></body></html>')
        once = clean(raw)
        self.assertEqual(clean(once), once)


class DangerousMarkupTest(unittest.TestCase):
    def test_active_and_foreign_subtrees_dropped(self):
        for raw in (
                '<script>alert(1)</script><p>ok</p>',
                '<script/>alert(1)</script><p>ok</p>',
                '<iframe srcdoc="<script>alert(1)</script>">'
                '</iframe><p>ok</p>',
                '<object data="data:text/html,x"></object><p>ok</p>',
                '<embed src="https://evil.example/x.swf"><p>ok</p>',
                '<form action="https://evil.example">'
                '<input name="password"></form><p>ok</p>',
                '<svg><a xlink:href="javascript:alert(1)">'
                '<text>x</text></a></svg><p>ok</p>',
                '<math><annotation-xml encoding="text/html">'
                '<script>alert(1)</script></annotation-xml>'
                '</math><p>ok</p>',
                '<template><img src=x onerror=alert(1)>'
                '</template><p>ok</p>',
                '<meta http-equiv="refresh" '
                'content="0;url=https://evil.example"><p>ok</p>',
                '<base href="https://evil.example/"><p>ok</p>',
                '<applet code="Evil.class" '
                'codebase="https://evil.example/"></applet>'
                '<p>ok</p>'):
            out = clean(raw)
            self.assertIn("<p>ok</p>", out, raw)
            self.assertNotIn("alert(1)", out, raw)
            self.assertNotIn("evil.example", out, raw)
            self.assertNotIn("<script", out, raw)
            self.assertNotIn("<iframe", out, raw)
            self.assertNotIn("<form", out, raw)
            self.assertNotIn("<svg", out, raw)
            self.assertNotIn("<math", out, raw)

    def test_scheme_allowlist(self):
        for raw in (
                '<a href="javascript:alert(1)">x</a>',
                '<a href="vbscript:msgbox">x</a>',
                '<a href="file:///etc/passwd">x</a>',
                '<a href="blob:https://evil.example/id">x</a>',
                '<a href="view-source:https://evil.example">x</a>',
                '<a href="data:text/html,<script>alert(1)'
                '</script>">x</a>',
                '<a href="data:image/svg+xml,'
                '<svg onload=alert(1)>">x</a>',
                '<button formaction="javascript:alert(1)">x'
                '</button>'):
            out = clean(raw)
            self.assertNotIn("alert(1)", out, raw)
            self.assertNotIn("evil.example", out, raw)
            self.assertNotIn("file:", out, raw)
            self.assertNotIn("blob:", out, raw)
            self.assertNotIn("view-source:", out, raw)
        # Inert / legitimate targets survive.
        self.assertIn('href="mailto:a@b.c"',
                      clean('<a href="mailto:a@b.c">m</a>'))
        self.assertIn('href="tel:+989120000000"',
                      clean('<a href="tel:+989120000000">t</a>'))
        self.assertIn("data:image/png;base64,AAAA",
                      clean('<img src="data:image/png;base64,AAAA">'))
        self.assertIn('href="#top"', clean('<a href="#top">t</a>'))


class CssTokenizerTest(unittest.TestCase):
    def test_hostile_css_removed_layout_kept(self):
        probes = [
            '<style>@import "https://evil.example/x.css";'
            'a{color:red}</style>',
            '<style>@\\69mport url(https://evil.example/x.css);'
            'a{color:red}</style>',
            '<style>a{background:url(https://evil.example/x.png);'
            'color:red}</style>',
            '<style>a{background:url("\\01https://evil.example'
            '/x.png")}</style>',
            '<style>a{background:url("\\\\\\\\evil.example'
            '/x.png")}</style>',
            '<style>a{background:url("/\\\\evil.example'
            '/x.png")}</style>',
            '<style>a{background:image-set(url(/ok.png) 1x,'
            '"https://evil.example/x.png" 2x)}</style>',
            '<style>a{background:image("https://evil.example'
            '/x.png")}</style>',
            '<style>a{background:cross-fade('
            '"https://evil.example/x.png",red)}</style>',
            '<style>a{width:expression(alert(1));color:red}'
            '</style>',
            '<style>a{width:expression (alert(1));color:red}'
            '</style>',
            '<style>a{behavior:url(/x.htc);color:red}</style>',
            '<style>a{-moz-binding:url(/x.xml#x);color:red}'
            '</style>',
        ]
        for raw in probes:
            out = clean(raw)
            self.assertNotIn("evil.example", out, raw)
            self.assertNotIn("alert(1)", out, raw)
            self.assertNotIn("behavior", out, raw)
            self.assertNotIn("-moz-binding", out, raw)
        self.assertIn("a{color:red}", clean(probes[0]))
        self.assertIn("color:red", clean(probes[2]))

    def test_css_text_is_not_code(self):
        # "@import" / url() inside a content string is text.
        raw = ('<style>a{content:"@import url(https://'
               'evil.example)";color:red}</style>')
        self.assertEqual(clean(raw), raw)
        # A selector class named like a dropped property stays.
        raw = '<style>.behavior{color:red}</style>'
        self.assertEqual(clean(raw), raw)

    def test_style_breakout_impossible(self):
        out = clean(
            '<style>a{content:"x"}</style>'
            '<script>alert(1)</script>')
        self.assertNotIn("<script", out)
        self.assertNotIn("alert(1)", out)


class HeadAndConvertTest(unittest.TestCase):
    def test_fragment_styles_relocated_to_head(self):
        converted, _report = \
            master.convert_imported_subscription_theme(
                "<style>:root{--bg:#222}</style>"
                "<div>{{username}}</div>")
        self.assertLess(converted.index("--bg:#222"),
                        converted.index("</head>"))
        self.assertIn("{{username}}", converted)

    def test_ensure_head_single_viewport_title(self):
        out = master.ensure_theme_document_head(
            '<html><head><title>Evil</title>'
            '<meta name="viewport" content="width=999">'
            '<style>body{}</style></head>'
            '<body>hi</body></html>', "Brand")
        self.assertEqual(out.count('name="viewport"'), 1)
        self.assertEqual(out.count("<title>"), 1)
        self.assertIn("<title>Brand</title>", out)
        self.assertNotIn("Evil", out)
        self.assertIn("body{}", out)


class _FakeReq:
    def __init__(self, form):
        self.form = form
        self.lang = "en"


class _FakeApp:
    def __init__(self, fetcher=None):
        self.cfg = {}
        if fetcher is not None:
            self.cfg["theme_fetcher"] = fetcher

    def now(self):
        return 1700000000


def _theme_db(path=":memory:"):
    conn = sqlite3.connect(path, timeout=10,
                           check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE IF NOT EXISTS sub_themes("
        "id TEXT PRIMARY KEY, owner_type TEXT, reseller_id TEXT,"
        "name TEXT, html TEXT, created_at INTEGER)")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS settings("
        "key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.commit()
    return conn


class ImportCapTest(unittest.TestCase):
    def test_plain_html_upload_capped_at_1mb(self):
        big = b"<html><body>" + b"x" * (1024 * 1024) + \
            b"</body></html>"
        data = "data:text/html;base64," + \
            base64.b64encode(big).decode()
        html_text, error = master._theme_html_from_import(
            _FakeApp(), _FakeReq({"theme_file_data": data}))
        self.assertIsNone(html_text)
        self.assertIn("1 MB", error)

    def test_github_fetch_capped_at_1mb(self):
        app = _FakeApp(fetcher=lambda url: "x" * (1024 * 1024 + 1))
        html_text, error = master._theme_html_from_import(
            app, _FakeReq({
                "theme_github_url":
                "https://github.com/a/b/blob/main/index.html"}))
        self.assertIsNone(html_text)
        self.assertIn("1 MB", error)

    def test_concurrent_imports_cannot_pass_owner_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "themes.db")
            conn = _theme_db(path)
            for n in range(master.MAX_THEMES_PER_OWNER - 1):
                conn.execute(
                    "INSERT INTO sub_themes VALUES(?,?,?,?,?,?)",
                    ("t%d" % n, "reseller", "r1", "t",
                     "<p>x</p>", 1))
            conn.commit()
            conn.close()

            barrier = threading.Barrier(2)

            def fetcher(url):
                # Both imports pass the early count check and
                # convert before either inserts.
                barrier.wait(timeout=10)
                return "<html><body><p>hi</p></body></html>"

            results = []

            def worker():
                c = _theme_db(path)
                try:
                    results.append(master._handle_theme_import(
                        _FakeApp(fetcher=fetcher),
                        _FakeReq({
                            "theme_github_url":
                            "https://github.com/a/b/blob/main/"
                            "index.html",
                            "theme_name": "race"}),
                        c, "reseller", "r1", "/reseller/themes",
                        lambda msg: ("error", msg)))
                finally:
                    c.close()

            threads = [threading.Thread(target=worker)
                       for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=20)
            self.assertEqual(len(results), 2)
            errors = [r for r in results
                      if isinstance(r, tuple) and r[0] == "error"]
            self.assertEqual(len(errors), 1, results)
            self.assertIn("Theme limit", errors[0][1])
            conn = _theme_db(path)
            count = conn.execute(
                "SELECT COUNT(*) FROM sub_themes").fetchone()[0]
            conn.close()
            self.assertEqual(count, master.MAX_THEMES_PER_OWNER)


class TenantIsolationTest(unittest.TestCase):
    def test_other_resellers_theme_never_renders(self):
        conn = _theme_db()
        conn.execute(
            "INSERT INTO sub_themes VALUES(?,?,?,?,?,?)",
            ("other-theme", "reseller", "r2", "t",
             "<p>other brand</p>", 1))
        conn.commit()
        reseller = {"id": "r1", "assigned_theme_id": "other-theme",
                    "active_theme_id": "", "allowed_theme_ids": "[]"}
        self.assertEqual(
            master.active_theme_html(conn, reseller), "")
        conn.close()


if __name__ == "__main__":
    unittest.main()
