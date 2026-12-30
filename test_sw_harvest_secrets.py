import argparse
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import sw_harvest_secrets as harvest


def _service_account(project="demo-gcp-proj", email="bot@demo-gcp-proj.iam.gserviceaccount.com", padding=""):
    sa = {
        "type": "service_account",
        "project_id": project,
        "private_key_id": "abc123def456",
        "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n",
        "client_email": email,
        "client_id": "123456789012345678901",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
    }
    if padding:
        sa["padding"] = padding
    return sa


def _external_account():
    return {
        "type": "external_account",
        "audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/pr",
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "token_url": "https://sts.googleapis.com/v1/token",
        "credential_source": {"file": "/var/run/secrets/token"},
    }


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

    def test_extract_gcp_service_account_json_variants(self):
        sa = _service_account()
        variants = {
            "compact": json.dumps(sa),
            "pretty": json.dumps(sa, indent=2),
            "escaped": "const cfg = " + json.dumps(json.dumps(sa)) + ";",
            "single_quoted": "const cfg = '" + json.dumps(sa).replace("'", "\\'") + "';",
            "multiline_template": "const cfg = `" + json.dumps(sa, indent=2) + "`;",
            "double_escaped": "const cfg = " + json.dumps(json.dumps(json.dumps(sa))) + ";",
        }
        for name, content in variants.items():
            with self.subTest(variant=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "credential.txt").write_text(content)
                found = harvest.extract_credentials(root)
                self.assertEqual(len(found), 1)
                credential = next(iter(found))
                parsed = json.loads(credential)
                self.assertEqual(parsed["type"], "service_account")
                self.assertEqual(parsed["project_id"], "demo-gcp-proj")
                self.assertEqual(parsed["client_email"], "bot@demo-gcp-proj.iam.gserviceaccount.com")
                self.assertIn("BEGIN PRIVATE KEY", parsed["private_key"])
                self.assertEqual(credential, json.dumps(parsed, ensure_ascii=False, separators=(",", ":")))

    def test_extract_gcp_json_requires_complete_fields_and_keeps_external_account_as_evidence(self):
        incomplete = _service_account()
        del incomplete["client_email"]
        ext = _external_account()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.js").write_text(json.dumps(incomplete) + "\n" + json.dumps(ext))
            found = harvest.extract_credentials(root)
        self.assertEqual(list(found), [json.dumps(ext, ensure_ascii=False, separators=(",", ":"))])
        self.assertEqual(harvest._gcp_json_kind(list(found)[0]), "external_account")
        self.assertFalse(harvest._is_verifiable_credential(list(found)[0]))

    def test_extract_gcp_tokens_and_verification_candidates(self):
        sa = _service_account()
        sa_cred = json.dumps(sa, ensure_ascii=False, separators=(",", ":"))
        ext_cred = json.dumps(_external_account(), ensure_ascii=False, separators=(",", ":"))
        ya29 = "ya29.a0AfH6SMBExampleTokenValue1234567890-_"
        aq = "AQ.Ab8RN6ExampleVertexExpressKey1234567890"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tokens.js").write_text(f'const a="{ya29}"; const b="{aq}"; const c="sk-proj-abcdefghijklmnopqrstuvwxyz123456";')
            (root / "sa.json").write_text(json.dumps(sa, indent=2))
            found = harvest.extract_credentials(root)
        self.assertIn(ya29, found)
        self.assertIn(aq, found)
        self.assertIn(sa_cred, found)
        ordered = harvest._prioritized_candidates([
            ("sk-proj-abcdefghijklmnopqrstuvwxyz123456", "tokens.js"),
            (ext_cred, "ext.json"),
            (ya29, "tokens.js"),
            (sa_cred, "sa.json"),
            (aq, "tokens.js"),
        ])
        self.assertEqual([c for c, _ in ordered[:4]], [ya29, sa_cred, aq, ext_cred])
        indices, items = harvest._verification_candidates(ordered, 4, "https://example.com/page")
        self.assertEqual([ordered[i][0] for i in indices], [ya29, sa_cred, aq, "sk-proj-abcdefghijklmnopqrstuvwxyz123456"])
        self.assertEqual(items[1]["credential"], sa_cred)
        self.assertNotIn(ext_cred, [item["credential"] for item in items])

    def test_gcp_candidate_cap_preserves_full_service_account_above_generic_limit(self):
        sa = _service_account(padding="P" * 6000)
        canonical = json.dumps(sa, ensure_ascii=False, separators=(",", ":"))
        self.assertGreater(len(canonical), 4096)
        self.assertLessEqual(len(canonical), harvest.MAX_GCP_CREDENTIAL_CHARS)
        oversized = _service_account(padding="Q" * (harvest.MAX_GCP_CREDENTIAL_CHARS + 1000))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sa.json").write_text(json.dumps(sa, indent=2))
            (root / "too-big.json").write_text(json.dumps(oversized))
            (root / "gitleaks.json").write_text(json.dumps([
                {"Secret": json.dumps(sa, indent=2), "RuleID": "gcp-service-account"},
                {"Secret": "generic-" + "x" * 5000, "RuleID": "generic-api-key"},
            ]))
            found = harvest.extract_credentials(root)
            scanned = harvest.parse_scanner_credentials(root)
        self.assertEqual(list(found), [canonical])
        self.assertEqual(list(scanned), [canonical])
        self.assertEqual(harvest._credential_cap(canonical), harvest.MAX_GCP_CREDENTIAL_CHARS)
        self.assertEqual(harvest._credential_cap("sk-proj-" + "x" * 5000), 4096)
        self.assertEqual(harvest._credential_cap("generic-" + "x" * 5000), 4096)

    def test_prioritization_keeps_gcp_within_report_limit(self):
        sa = _service_account()
        sa_cred = json.dumps(sa, ensure_ascii=False, separators=(",", ":"))
        generic = [(f"gsk_{i:024d}", f"f{i}.js") for i in range(harvest.MAX_REPORT_CANDIDATES + 5)]
        ordered = harvest._prioritized_candidates(generic + [(sa_cred, "sa.json")])
        sliced = ordered[:harvest.MAX_REPORT_CANDIDATES]
        self.assertEqual(sliced[0][0], sa_cred)
        self.assertEqual(len(sliced), harvest.MAX_REPORT_CANDIDATES)

    def test_harvest_keeps_full_sa_and_verifies_gcp_without_wif(self):
        sa = _service_account(padding="P" * 6000)
        canonical = json.dumps(sa, ensure_ascii=False, separators=(",", ":"))
        ext = json.dumps(_external_account(), ensure_ascii=False, separators=(",", ":"))
        ya29 = "ya29.a0AfH6SMBExampleTokenValue1234567890-_"
        aq = "AQ.Ab8RN6ExampleVertexExpressKey1234567890"
        page_html = f"<script>window.cfg={json.dumps(sa)};window.ext={json.dumps(ext)};window.t='{ya29}';window.k='{aq}';</script>"

        def fake_download(url, dest, timeout, max_bytes, session=None):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(page_html, encoding="utf-8")
            return True, ""

        captured_batches = []

        def fake_batch(items, timeout=90):
            captured_batches.append(items)
            return [{"provider": "vertex-ai", "valid": True, "billable": True} for _ in items]

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"SW_VERIFY_URL": "http://verify.local"}):
            args = argparse.Namespace(
                url="https://example.com/page",
                out=tmp,
                max_js=10,
                max_maps=0,
                timeout=300,
                verify=True,
                verify_limit=10,
            )
            with mock.patch.object(harvest, "_new_harvest_session", return_value=None), \
                 mock.patch.object(harvest, "curl_download", side_effect=fake_download), \
                 mock.patch.object(harvest, "run_bounded", return_value={"exit_code": 0, "stdout": "", "stderr": ""}), \
                 mock.patch.object(harvest, "verify_credentials_batch", side_effect=fake_batch):
                summary = harvest.harvest(args)
        self.assertTrue(summary["ok"])
        self.assertEqual(len(captured_batches), 1)
        batch_credentials = [item["credential"] for item in captured_batches[0]]
        self.assertIn(canonical, batch_credentials)
        self.assertIn(ya29, batch_credentials)
        self.assertIn(aq, batch_credentials)
        self.assertNotIn(ext, batch_credentials)
        self.assertIn(canonical, [item["credential"] for item in summary["candidates"]])
        self.assertIn(ext, [item["credential"] for item in summary["candidates"]])
        self.assertEqual(summary["verification_attempts"], 3)


if __name__ == "__main__":
    unittest.main()
