"""Loopback + traversal + input guards for the YARA-X Sigma Forge server.

Live-server tests run on an ephemeral port (never :8133): Host allowlisting,
trusted-origin CORS echo, 1 MiB scan cap, malformed-input 400s, static
traversal rejection, and neutral security banners.
"""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

from server import (
    PRESETS,
    YaraForgeHandler,
    _is_trusted_host,
    _safe_rel,
)

GUARD_PORT = 18240


def _raw(method, target, host="127.0.0.1", origin=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", GUARD_PORT, timeout=10.0)
    hdrs = {"Host": host}
    if origin is not None:
        hdrs["Origin"] = origin
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(data))
    try:
        conn.request(method, target, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = dict(resp.getheaders())
        status = resp.status
    except (BrokenPipeError, ConnectionResetError, http.client.HTTPException, OSError):
        status, payload, headers = "TRANSPORT-REFUSED", b"", {}
    conn.close()
    return status, headers, payload


class TestYaraHelpers(unittest.TestCase):
    def test_trusted_hosts(self):
        self.assertTrue(_is_trusted_host("127.0.0.1:18240"))
        self.assertTrue(_is_trusted_host("localhost"))
        self.assertTrue(_is_trusted_host("[::1]:18240"))
        self.assertFalse(_is_trusted_host("evil.example"))
        self.assertFalse(_is_trusted_host("8.8.8.8"))
        self.assertFalse(_is_trusted_host(""))
        self.assertFalse(_is_trusted_host(None))

    def test_safe_rel(self):
        self.assertEqual(_safe_rel("/index.html"), "index.html")
        self.assertEqual(_safe_rel("/"), "")
        self.assertEqual(_safe_rel("/../../etc/passwd"), "")
        self.assertEqual(_safe_rel("/%2e%2e/%2e%2e/etc/passwd"), "")
        self.assertEqual(_safe_rel("/C:/Windows/win.ini"), "")


class TestYaraLiveGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", GUARD_PORT), YaraForgeHandler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def test_evil_host_403(self):
        status, _, _ = _raw("GET", "/health", host="evil.example")
        self.assertEqual(status, 403)
        status, _, _ = _raw("POST", "/api/scan", host="8.8.8.8", body="{}")
        self.assertEqual(status, 403)

    def test_evil_origin_post_403(self):
        status, _, payload = _raw("POST", "/api/scan", origin="https://evil.example",
                                  body=json.dumps({"payload": "hello"}))
        self.assertEqual(status, 403)
        self.assertIn(b"cross-origin", payload)

    def test_local_origin_scan_ok(self):
        status, _, payload = _raw("POST", "/api/scan", origin="http://127.0.0.1:3000",
                                  body=json.dumps({"payload": "vssadmin delete shadows /all /quiet"}))
        self.assertEqual(status, 200)
        data = json.loads(payload.decode())
        self.assertEqual(data["verdict"], "SUSPICIOUS")
        self.assertIn("entropy", data)

    def test_oversized_body_413(self):
        status, _, _ = _raw("POST", "/api/scan", body='{"payload": "' + "x" * 1_100_000 + '"}')
        self.assertIn(status, (413, "TRANSPORT-REFUSED"))

    def test_malformed_and_nondict_400(self):
        status, _, _ = _raw("POST", "/api/scan", body="{nope")
        self.assertEqual(status, 400)
        status, _, _ = _raw("POST", "/api/scan", body="[1,2]")
        self.assertEqual(status, 400)

    def test_nonstr_payload_sanitized(self):
        status, _, payload = _raw("POST", "/api/scan", body=json.dumps({"payload": ["x"]}))
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload.decode())["verdict"], "CLEAN")

    def test_static_traversal_safe(self):
        # stdlib translate_path filters '..' -> missing file -> 404.
        # The invariant is zero /etc/passwd leakage.
        status, _, payload = _raw("GET", "/../../etc/passwd")
        self.assertEqual(status, 404)
        self.assertNotIn(b"root:x:", payload)
        status, _, payload = _raw("GET", "/%2e%2e/%2e%2e/etc/passwd")
        self.assertNotIn(b"root:x:", payload)

    def test_no_directory_listing(self):
        status, _, payload = _raw("GET", "/assets/")
        self.assertIn(status, (403, 404))
        self.assertNotIn(b"Directory listing", payload)

    def test_banner_and_security_headers(self):
        status, headers, _ = _raw("GET", "/api/presets")
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("Server", "").startswith("YaraForge"))
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1")
        self.assertEqual(headers.get("Vary"), "Origin")
        self.assertIn("nosniff", headers.get("X-Content-Type-Options", ""))
        self.assertIn("frame-ancestors", headers.get("Content-Security-Policy", ""))

    def test_trusted_origin_echoed(self):
        _, headers, _ = _raw("GET", "/health", origin="http://localhost:3000")
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://localhost:3000")


if __name__ == "__main__":
    unittest.main()
