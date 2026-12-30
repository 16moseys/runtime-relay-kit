import http.server
import io
import json
import threading
import unittest
from unittest.mock import patch

import sw_probe


class _ProbeHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/ok")
            self.send_header("Server", "test-edge")
            self.end_headers()
            return
        if self.path == "/missing":
            body = b"<html><title>Not Found</title></html>"
            self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"<html><head><title>  Hello &amp; World  </title></head><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "nginx/1.25")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class TestSwProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_extract_title_unescapes_and_collapses_whitespace(self):
        self.assertEqual(
            sw_probe.extract_title("<title>\n  Foo &amp; Bar \t </title>"),
            "Foo & Bar",
        )

    def test_normalize_target(self):
        self.assertEqual(sw_probe.normalize_target("example.com"), ("https://example.com", True))
        self.assertEqual(sw_probe.normalize_target("http://example.com/a", "/b"), ("http://example.com/a/b", False))
        self.assertEqual(sw_probe.normalize_target("# comment"), ("", False))

    def test_probe_live_http_and_404_and_redirect(self):
        base = f"http://127.0.0.1:{self.port}"
        res = sw_probe.probe_target(base)
        self.assertIsNotNone(res)
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["title"], "Hello & World")
        self.assertEqual(res["server"], "nginx/1.25")

        res404 = sw_probe.probe_target(f"{base}/missing")
        self.assertIsNotNone(res404)
        self.assertEqual(res404["status"], 404)
        self.assertEqual(res404["title"], "Not Found")

        res302 = sw_probe.probe_target(f"{base}/redirect", follow_redirects=False)
        self.assertIsNotNone(res302)
        self.assertEqual(res302["status"], 302)
        self.assertEqual(res302["location"], "/ok")

    def test_cli_json_and_filter_codes(self):
        base = f"http://127.0.0.1:{self.port}"
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = sw_probe.main(["--json", "-fc", "404", base, f"{base}/missing"])
        self.assertEqual(rc, 0)
        lines = [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["status"], 200)

    def test_cffi_impersonate_path_invoked_when_available(self):
        called = {}

        class _FakeResp:
            status_code = 200
            url = "https://example.com/"
            content = b"<title>CF Ok</title>"
            headers = {"Server": "cloudflare", "Content-Type": "text/html"}

        class _FakeCFFI:
            @staticmethod
            def request(**kwargs):
                called.update(kwargs)
                return _FakeResp()

        with patch.object(sw_probe, "_cffi_requests", _FakeCFFI):
            res = sw_probe.probe_target("example.com")
        self.assertIsNotNone(res)
        self.assertEqual(called["impersonate"], "chrome")
        self.assertTrue(called["stream"])
        self.assertEqual(res["title"], "CF Ok")
        self.assertEqual(res["server"], "cloudflare")

    def test_cffi_streams_bounded_and_skips_binary_body(self):
        chunks_pulled = [0]
        closed = [False]

        class _BigStreamResp:
            status_code = 200
            url = "https://example.com/big"
            headers = {"Content-Type": "text/html", "Content-Length": str(10 * 1024 * 1024)}

            def iter_content(self, chunk_size=16384):
                yield b"<title>Streamed</title>" + b"A" * (64 * 1024)
                chunks_pulled[0] += 1
                for _ in range(100):
                    chunks_pulled[0] += 1
                    yield b"B" * (64 * 1024)

            def close(self):
                closed[0] = True

        class _FakeStreamCFFI:
            @staticmethod
            def request(**kwargs):
                return _BigStreamResp()

        with patch.object(sw_probe, "_cffi_requests", _FakeStreamCFFI):
            res = sw_probe.probe_target("https://example.com/big")
        self.assertEqual(res["title"], "Streamed")
        self.assertTrue(closed[0])
        # Should stop right after hitting MAX_BODY_BYTES (256KB = ~4 chunks of 64KB), not pull all 100 chunks.
        self.assertLessEqual(chunks_pulled[0], 6)

        bin_pulled = [0]

        class _BinaryResp:
            status_code = 200
            url = "https://example.com/video.mp4"
            headers = {"Content-Type": "video/mp4", "Content-Length": "99999999"}

            def iter_content(self, chunk_size=16384):
                bin_pulled[0] += 1
                yield b"\x00\x01\x02"

            def close(self):
                pass

        class _FakeBinCFFI:
            @staticmethod
            def request(**kwargs):
                return _BinaryResp()

        with patch.object(sw_probe, "_cffi_requests", _FakeBinCFFI):
            res_bin = sw_probe.probe_target("https://example.com/video.mp4")
        self.assertEqual(res_bin["status"], 200)
        self.assertEqual(res_bin["content_type"], "video/mp4")
        self.assertEqual(res_bin["content_length"], 99999999)
        self.assertEqual(bin_pulled[0], 0)

    def test_cffi_reuses_thread_local_session_and_clears_cookies(self):
        created = []
        cookie_clears = [0]

        class _FakeCookies:
            def clear(self):
                cookie_clears[0] += 1

        class _FakeSession:
            def __init__(self, impersonate="chrome"):
                self.impersonate = impersonate
                self.cookies = _FakeCookies()
                self.closed = False
                self.calls = 0
                created.append(self)

            def request(self, **kwargs):
                self.calls += 1

                class _R:
                    status_code = 200
                    url = kwargs["url"]
                    headers = {"Content-Type": "text/html"}
                    content = b"<title>Pooled</title>"

                    def close(self):
                        pass

                return _R()

            def close(self):
                self.closed = True

        class _FakeCFFIWithSession:
            Session = _FakeSession

        sw_probe.close_sessions()
        with patch.object(sw_probe, "_cffi_requests", _FakeCFFIWithSession):
            r1 = sw_probe.probe_target("https://example.com/a")
            r2 = sw_probe.probe_target("https://example.com/b")
            self.assertEqual(r1["title"], "Pooled")
            self.assertEqual(r2["title"], "Pooled")
            self.assertEqual(len(created), 1)
            self.assertEqual(created[0].calls, 2)
            self.assertEqual(cookie_clears[0], 2)
            sw_probe.close_sessions()
            self.assertTrue(created[0].closed)

    def test_intent_cache_hits_and_skips_custom_headers(self):
        import os
        import tempfile

        calls = [0]

        class _Resp:
            status_code = 200
            url = "https://example.com/app.js"
            headers = {"Content-Type": "application/javascript"}
            content = b"console.log('cached');"

            def close(self):
                pass

        class _FakeCFFI:
            @staticmethod
            def request(**kwargs):
                calls[0] += 1
                return _Resp()

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"INTENT_DIR": tmp}, clear=False), patch.object(
                sw_probe, "_cffi_requests", _FakeCFFI
            ):
                r1 = sw_probe.probe_target("https://example.com/app.js", follow_redirects=True)
                r2 = sw_probe.probe_target("https://example.com/app.js", follow_redirects=True)
                self.assertEqual(calls[0], 1)
                self.assertEqual(r1["status"], 200)
                self.assertEqual(r2["elapsed_ms"], 0)
                # Custom header must bypass cache
                r3 = sw_probe.probe_target(
                    "https://example.com/app.js",
                    headers={"Authorization": "Bearer secret"},
                    follow_redirects=True,
                )
                self.assertEqual(calls[0], 2)
                self.assertEqual(r3["status"], 200)
                # Stats file should have 1 miss + 1 hit
                stats_lines = [
                    json.loads(line)
                    for line in open(os.path.join(tmp, ".sw_http_cache", ".stats.jsonl"), encoding="utf-8")
                    if line.strip()
                ]
                self.assertEqual(sum(x.get("m", 0) for x in stats_lines), 1)
                self.assertEqual(sum(x.get("h", 0) for x in stats_lines), 1)

            # Judge clean-room disable flag must bypass cache completely
            with patch.dict(
                os.environ,
                {"SW_HTTP_CACHE_DIR": os.path.join(tmp, ".sw_http_cache"), "SW_HTTP_CACHE_DISABLE": "1"},
                clear=False,
            ), patch.object(sw_probe, "_cffi_requests", _FakeCFFI):
                sw_probe.probe_target("https://example.com/app.js", follow_redirects=True)
                self.assertEqual(calls[0], 3)

    def test_urllib_decompresses_gzip_body(self):
        import gzip

        payload = b"<html><title>Gzipped Title</title></html>"
        compressed = gzip.compress(payload)
        self.assertEqual(sw_probe._decode_urllib_body(compressed, "gzip", 1024), payload)
        self.assertEqual(sw_probe.MAX_BODY_BYTES, 128 * 1024)


if __name__ == "__main__":
    unittest.main()
