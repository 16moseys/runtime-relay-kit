import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import sw_harvest_secrets as harvest


class HarvestHelpersTest(unittest.TestCase):
    def test_html_parser_extracts_script_and_preload_urls(self):
        parser = harvest.AssetHTMLParser()
        parser.feed('''
            <script src="/assets/app.js"></script>
            <link rel="modulepreload" href="https://cdn.example.com/chunk.mjs">
            <link rel="stylesheet" href="/assets/app.css">
            <script>window.config={apiKey:"AIzaAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}</script>
        ''')
        self.assertEqual(parser.urls, ["/assets/app.js", "https://cdn.example.com/chunk.mjs"])
        self.assertEqual(len(parser.inline), 1)

    def test_source_map_urls_prefers_explicit_relative_mapping(self):
        self.assertEqual(
            harvest.source_map_urls("https://cdn.example.com/a/app.js", "//# sourceMappingURL=../maps/app.js.map"),
            ["https://cdn.example.com/maps/app.js.map"],
        )
        self.assertEqual(
            harvest.source_map_urls("https://cdn.example.com/app.js", "console.log(1)"),
            ["https://cdn.example.com/app.js.map"],
        )

    def test_extract_credentials_deduplicates_and_ignores_large_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.js").write_text('const a="sk-proj-abcdefghijklmnopqrstuvwxyz123456";')
            (root / "b.js").write_text('const b="sk-proj-abcdefghijklmnopqrstuvwxyz123456";')
            google_key = "AIza" + "A" * 35
            (root / "public.txt").write_text(google_key)
            (root / "image.png").write_text("sk-ant-abcdefghijklmnopqrstuvwxyz123456")
            found = harvest.extract_credentials(root)
            self.assertEqual(len(found), 2)
            self.assertIn("sk-proj-abcdefghijklmnopqrstuvwxyz123456", found)
            self.assertIn(google_key, found)
            self.assertNotIn("sk-ant-abcdefghijklmnopqrstuvwxyz123456", found)

    def test_parse_scanner_jsonl_extracts_exact_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gitleaks.json").write_text(json.dumps({
                "Secret": "gsk_abcdefghijklmnopqrstuvwxyz123456",
                "DetectorName": "Groq",
            }))
            found = harvest.parse_scanner_credentials(root)
            self.assertEqual(list(found), ["gsk_abcdefghijklmnopqrstuvwxyz123456"])

    def test_parse_scanner_array_preserves_non_prefixed_exact_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gitleaks.json").write_text(json.dumps([
                {"Secret": "azure-openai-live-secret", "RuleID": "generic-api-key"},
            ]))
            found = harvest.parse_scanner_credentials(root)
            self.assertEqual(list(found), ["azure-openai-live-secret"])

    def test_verify_never_puts_credential_in_argv(self):
        completed = mock.Mock(returncode=0, stdout='{"valid":true,"billable":true}', stderr="")
        with mock.patch("subprocess.run", return_value=completed) as run:
            result = harvest.verify_credential("sk-proj-secret-value")
        self.assertTrue(result["billable"])
        self.assertNotIn("sk-proj-secret-value", run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["input"], "sk-proj-secret-value")

    def test_verify_malformed_output_fails_closed(self):
        with mock.patch("sw_harvest_secrets.run_bounded", return_value={"exit_code": 1, "stdout": "not-json", "stderr": ""}):
            result = harvest.verify_credential("anything")
        self.assertFalse(result["valid"])
        self.assertFalse(result["billable"])

    def test_curl_download_reuses_session_and_enforces_max_bytes(self):
        clears = [0]

        class _FakeCookies:
            def clear(self):
                clears[0] += 1

        class _FakeResp:
            def __init__(self, status, chunks, cl=None):
                self.status_code = status
                self._chunks = chunks
                self.headers = {"Content-Length": str(cl)} if cl is not None else {}

            def iter_content(self, chunk_size=32768):
                for c in self._chunks:
                    yield c

            def close(self):
                pass

        class _FakeSession:
            def __init__(self):
                self.cookies = _FakeCookies()
                self.urls = []

            def get(self, url, **kwargs):
                self.urls.append(url)
                if url.endswith("/big.js"):
                    return _FakeResp(200, [b"A" * 60, b"B" * 60])
                return _FakeResp(200, [b"console.log(1);"])

        sess = _FakeSession()
        with tempfile.TemporaryDirectory() as tmp:
            ok_dest = Path(tmp) / "ok.js"
            ok, err = harvest.curl_download("https://example.com/ok.js", ok_dest, 10, 100, session=sess)
            self.assertTrue(ok, err)
            self.assertEqual(ok_dest.read_bytes(), b"console.log(1);")

            big_dest = Path(tmp) / "big.js"
            ok2, err2 = harvest.curl_download("https://example.com/big.js", big_dest, 10, 100, session=sess)
            self.assertFalse(ok2)
            self.assertIn("exceeds max_bytes", err2)
            self.assertFalse(big_dest.exists())
            self.assertEqual(clears[0], 2)
            self.assertEqual(len(sess.urls), 2)

    def test_intent_cache_reuses_downloaded_file_across_calls(self):
        import os

        class _FakeResp:
            status_code = 200
            headers = {"Content-Length": "15"}
            content = b"console.log(2);"

            def close(self):
                pass

        class _FakeSession:
            def __init__(self):
                self.urls = []

            def get(self, url, **kwargs):
                self.urls.append(url)
                return _FakeResp()

        sess = _FakeSession()
        with tempfile.TemporaryDirectory() as tmp:
            intent_dir = Path(tmp) / "intent"
            intent_dir.mkdir()
            old_intent = os.environ.get("INTENT_DIR")
            os.environ["INTENT_DIR"] = str(intent_dir)
            try:
                d1 = Path(tmp) / "a.js"
                d2 = Path(tmp) / "b.js"
                ok1, err1 = harvest.curl_download("https://example.com/shared.js", d1, 10, 1024, session=sess)
                ok2, err2 = harvest.curl_download("https://example.com/shared.js", d2, 10, 1024, session=sess)
                self.assertTrue(ok1, err1)
                self.assertTrue(ok2, err2)
                self.assertEqual(d2.read_bytes(), b"console.log(2);")
                self.assertEqual(len(sess.urls), 1)
            finally:
                if old_intent is None:
                    os.environ.pop("INTENT_DIR", None)
                else:
                    os.environ["INTENT_DIR"] = old_intent


if __name__ == "__main__":
    unittest.main()
