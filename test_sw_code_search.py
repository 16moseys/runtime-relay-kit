import io
import json
import os
import tarfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import sw_code_search as scs


def make_tar_gz(files: dict[str, bytes], prefix: str = "repo-main") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, data in files.items():
            info = tarfile.TarInfo(name=f"{prefix}/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _MockServer(HTTPServer):
    allow_reuse_address = True


class TestSwCodeSearch(unittest.TestCase):
    def setUp(self):
        self.tarball = make_tar_gz(
            {
                "config/app.env": b"API_URL=https://api.acme.example\nSECRET_KEY=sk-test-123456\n",
                "src/main.py": b"def connect():\n    return 'https://internal.acme.example/v1'\n",
                "node_modules/pkg/index.js": b"SECRET_KEY=should-be-excluded\n",
                "assets/logo.png": b"\x89PNG\r\n\x1a\n\x00\x00SECRET_KEY=binary\n",
            }
        )
        tarball_ref = self.tarball

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path.startswith("/orgs/acme/repos"):
                    body = json.dumps([{"full_name": "acme/webapp"}]).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/search/repositories"):
                    body = json.dumps({"items": [{"full_name": "acme/webapp"}, {"full_name": "acme/sdk"}]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/acme/webapp/tar.gz/") or self.path.startswith("/acme/sdk/tar.gz/"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-gzip")
                    self.end_headers()
                    self.wfile.write(tarball_ref)
                    return
                self.send_response(404)
                self.end_headers()

        self.srv = _MockServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_explicit_repo_tarball_scan_excludes_node_modules_and_binary(self):
        buf = io.StringIO()
        orig = scs.sys.stdout
        scs.sys.stdout = buf
        try:
            rc = scs.main(
                [
                    "SECRET_KEY|internal\\.acme\\.example",
                    "--repo",
                    "acme/webapp",
                    "--github-api-base",
                    self.base,
                    "--codeload-base",
                    self.base,
                    "--strategy",
                    "tarball",
                ]
            )
        finally:
            scs.sys.stdout = orig
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["repos_scanned"], 1)
        paths = [m["path"] for m in data["matches"]]
        self.assertIn("config/app.env", paths)
        self.assertIn("src/main.py", paths)
        self.assertNotIn("node_modules/pkg/index.js", paths)
        self.assertNotIn("assets/logo.png", paths)

    def test_query_repo_discovery_and_compact_budget(self):
        buf = io.StringIO()
        orig = scs.sys.stdout
        scs.sys.stdout = buf
        try:
            rc = scs.main(
                [
                    "acme\\.example",
                    "--query",
                    "acme webapp",
                    "--github-api-base",
                    self.base,
                    "--codeload-base",
                    self.base,
                    "--strategy",
                    "tarball",
                    "--max-bytes",
                    "320",
                ]
            )
        finally:
            scs.sys.stdout = orig
        self.assertEqual(rc, 0)
        raw = buf.getvalue().strip()
        self.assertLessEqual(len(raw.encode("utf-8")), 320)
        data = json.loads(raw)
        self.assertEqual(data["repos"], ["acme/webapp", "acme/sdk"])
        self.assertTrue(data["truncated"])

    def test_org_discovery_mode(self):
        repos = scs.discover_repos("org:acme", api_base=self.base, max_repos=5)
        self.assertEqual(repos, ["acme/webapp"])

    def test_exclude_pattern_flag(self):
        buf = io.StringIO()
        orig = scs.sys.stdout
        scs.sys.stdout = buf
        try:
            rc = scs.main(
                [
                    "acme\\.example",
                    "--repo",
                    "acme/webapp",
                    "--exclude-pattern",
                    "*.env",
                    "--github-api-base",
                    self.base,
                    "--codeload-base",
                    self.base,
                    "--strategy",
                    "tarball",
                ]
            )
        finally:
            scs.sys.stdout = orig
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        paths = [m["path"] for m in data["matches"]]
        self.assertEqual(paths, ["src/main.py"])


if __name__ == "__main__":
    unittest.main()
