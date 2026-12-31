"""Round 70: curl lane for update downloads.

Live through 1.2.20 the Python lane died received=0 while
curl on the same host fetched the zip in <1s. Attempts now
alternate curl/python; curl never follows redirects itself,
each Location is allowlist-validated first, and HTTP errors
surface as HTTPError like urllib.
"""
import os
import stat
import tempfile
import time
import unittest
import ipaddress
import urllib.error

import app as panel


def _fake_curl(directory, header_block, body=b""):
    path = os.path.join(directory, "curl")
    # Round 71: curl downloads to files (-D headers, -o body).
    script = (
        "#!/bin/sh\n"
        "hdr=''\n"
        "body=''\n"
        "prev=''\n"
        "for a in \"$@\"; do\n"
        "  if [ \"$prev\" = '-D' ]; then hdr=\"$a\"; fi\n"
        "  if [ \"$prev\" = '-o' ]; then body=\"$a\"; fi\n"
        "  prev=\"$a\"\n"
        "done\n"
        "printf '%s' \"$FAKE_HDR\" > \"$hdr\"\n"
        "printf '%s' \"$FAKE_BODY\" > \"$body\"\n"
    )
    with open(path, "w") as fh:
        fh.write(script)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    os.environ["FAKE_HDR"] = header_block
    os.environ["FAKE_BODY"] = body.decode("latin-1")
    return path


class CurlLaneTest(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp()
        self._which = panel.shutil.which

    def tearDown(self):
        panel.shutil.which = self._which
        os.environ.pop("FAKE_HDR", None)
        os.environ.pop("FAKE_BODY", None)

    def _open(self):
        return panel._curl_update_open(
            "https://github.com/RMDxRambod/RMD-Panel/releases/"
            "latest/download/panel-version.json",
            {"Accept": "application/octet-stream"},
            time.monotonic() + 30, 65536)

    def test_parse_headers_last_block_wins(self):
        raw = (b"HTTP/1.1 200 Connection established\r\n\r\n"
               b"HTTP/2 302\r\nLocation: https://github.com/x\r\n\r\n")
        status, headers = panel._parse_curl_headers(raw)
        self.assertEqual(status, 302)
        self.assertEqual(headers["location"], "https://github.com/x")

    def test_body_streams_through_adapter(self):
        fake = _fake_curl(
            self._dir,
            "HTTP/2 200\r\nContent-Length: 5\r\n\r\n", b"hello")
        panel.shutil.which = lambda name: fake
        with self._open() as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.read1(64), b"hello")

    def test_unsafe_redirect_refused_before_next_leg(self):
        fake = _fake_curl(
            self._dir,
            "HTTP/2 302\r\nLocation: https://evil.example/x\r\n\r\n")
        panel.shutil.which = lambda name: fake
        with self.assertRaises(panel._UpdateDownloadError):
            self._open()

    def test_http_error_surfaces_like_urllib(self):
        fake = _fake_curl(
            self._dir,
            "HTTP/2 403\r\nRetry-After: 60\r\n"
            "Content-Length: 2\r\n\r\n", b"no")
        panel.shutil.which = lambda name: fake
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._open()
        self.assertEqual(ctx.exception.code, 403)
        self.assertEqual(
            ctx.exception.headers.get("Retry-After"), "60")


class RegistrableIPTest(unittest.TestCase):
    def test_multicast_and_reserved_never_registrable(self):
        for raw in ("224.0.0.1", "239.255.255.250",
                    "240.0.0.1", "0.0.0.0"):
            self.assertFalse(panel.registrable_client_ip(
                ipaddress.ip_address(raw), manual=True), raw)
            self.assertFalse(panel.registrable_client_ip(
                ipaddress.ip_address(raw)), raw)

    def test_cgnat_manual_still_accepted(self):
        self.assertTrue(panel.registrable_client_ip(
            ipaddress.ip_address("100.64.1.2"), manual=True))


if __name__ == "__main__":
    unittest.main()
