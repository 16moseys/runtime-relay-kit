#!/usr/bin/env python3
"""One-shot public web asset and credential harvester for stateless runners.

Downloads a page's JavaScript and available source maps into one temporary work
area, runs jsluice/gitleaks/trufflehog, extracts known credential formats, and
optionally triages them with sw-verify-cred. The JSON stdout is deliberately
bounded; full scanner output remains under --out for the lifetime of the job.
"""

import argparse
import ast
import hashlib
import html.parser
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

try:
    from curl_cffi import requests as _cffi_requests
except ImportError:
    _cffi_requests = None

MAX_REPORT_CANDIDATES = 60
MAX_SCAN_FILES = 350
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_CREDENTIAL_CHARS = 4096
# A normal service-account key is only a few KiB. Keep complete structured GCP
# credentials intact without allowing a single candidate to dominate the report.
MAX_GCP_CREDENTIAL_CHARS = 64 * 1024
MAX_GCP_JSON_SOURCE_CHARS = 4 * MAX_GCP_CREDENTIAL_CHARS
DEFAULT_CACHE_TTL_SEC = 1800
DEFAULT_CACHE_MAX_BYTES = 5 * 1024 * 1024

CREDENTIAL_RE = re.compile(
    r"(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-svcacct-[A-Za-z0-9_-]{20,}|"
    r"sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[A-Za-z0-9]{20,}|"
    r"gsk_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9_-]{20,}|"
    r"hf_[A-Za-z0-9]{20,}|r8_[A-Za-z0-9]{20,}|fw_[A-Za-z0-9_-]{20,}|"
    r"csk-[A-Za-z0-9_-]{20,}|tgp_v1_[A-Za-z0-9_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|AQ\.[0-9A-Za-z_-][0-9A-Za-z._-]{18,}[0-9A-Za-z_-]|"
    r"ya29\.[0-9A-Za-z_-][0-9A-Za-z._-]{18,}[0-9A-Za-z_-]|AKIA[0-9A-Z]{16}|"
    r"ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|"
    r"xox[baprs]-[0-9A-Za-z-]{16,}|"
    r"sk-[A-Za-z0-9]{32,})"
)
AI_PREFIXES = (
    "sk-proj-", "sk-svcacct-", "sk-ant-", "sk-or-v1-", "sk-", "gsk_",
    "xai-", "pplx-", "hf_", "r8_", "fw_", "csk-", "tgp_v1_", "AIza",
)
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".zip", ".gz"}
QUOTED_JSON_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`',
    re.DOTALL,
)


class AssetHTMLParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []
        self.inline = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            if attrs.get("src"):
                self.urls.append(attrs["src"])
        elif tag == "link" and attrs.get("href"):
            rel = set(str(attrs.get("rel", "")).lower().split())
            if rel.intersection({"modulepreload", "preload"}) and (
                attrs.get("as") == "script" or str(attrs["href"]).lower().split("?")[0].endswith((".js", ".mjs"))
            ):
                self.urls.append(attrs["href"])

    def handle_data(self, data):
        # The parser also sees non-script text; the small inline handler below is
        # intentionally conservative and only stores snippets with useful markers.
        if any(marker in data for marker in ("sourceMappingURL", "apiKey", "api_key", "AIza", "AQ.", "ya29.", "service_account", "external_account", "sk-proj-", "sk-ant-")):
            self.inline.append(data[:MAX_TEXT_BYTES])


def safe_name(url, suffix=".js"):
    parsed = urllib.parse.urlsplit(url)
    base = os.path.basename(parsed.path) or "asset"
    base = re.sub(r"[^A-Za-z0-9_.-]", "_", base)[:80]
    if not base.endswith(suffix):
        base += suffix
    digest = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    return f"{digest}-{base}"


def run_bounded(argv, timeout, cwd=None, input_text=None):
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            input=input_text,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return {
            "exit_code": proc.returncode,
            "stdout": proc.stdout[-2_000_000:],
            "stderr": proc.stderr[-4000:],
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"exit_code": None, "stdout": "", "stderr": str(exc)[:1000]}


def _new_harvest_session():
    session_cls = getattr(_cffi_requests, "Session", None)
    if session_cls is None:
        return None
    try:
        return session_cls(impersonate=os.environ.get("SW_HARVEST_IMPERSONATE", "chrome"))
    except Exception:
        return None


def _cache_dir():
    if os.environ.get("SW_HTTP_CACHE_DISABLE", "").strip().lower() in {"1", "true", "yes"}:
        return None
    explicit = os.environ.get("SW_HTTP_CACHE_DIR", "").strip()
    if explicit:
        return Path(explicit)
    intent_dir = os.environ.get("INTENT_DIR", "").strip()
    if intent_dir:
        return Path(intent_dir) / ".sw_http_cache"
    return None


def _cache_ttl_sec():
    raw = os.environ.get("SW_HTTP_CACHE_TTL_SEC", "").strip()
    if raw:
        try:
            v = float(raw)
            if v > 0:
                return v
        except ValueError:
            pass
    return float(DEFAULT_CACHE_TTL_SEC)


def _cache_max_bytes():
    raw = os.environ.get("SW_HTTP_CACHE_MAX_BYTES", "").strip()
    if raw:
        try:
            v = int(raw)
            if v > 0:
                return v
        except ValueError:
            pass
    return DEFAULT_CACHE_MAX_BYTES


def _record_cache_stat(cache_dir, *, hit, saved_bytes=0):
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        line = (
            f'{{"h":1,"b":{max(0, int(saved_bytes))}}}\n'
            if hit
            else '{"m":1}\n'
        )
        fd = os.open(
            str(cache_dir / ".stats.jsonl"),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o644,
        )
        try:
            os.write(fd, line.encode("ascii"))
        finally:
            os.close(fd)
    except Exception:
        pass


def _shared_get_cache_path(cache_dir, url):
    key = hashlib.sha256(f"get|{url}".encode("utf-8")).hexdigest()
    return cache_dir / f"get_{key}.bin"


def _try_copy_from_cache(url, dest, max_bytes):
    cdir = _cache_dir()
    if cdir is None:
        return False
    cpath = _shared_get_cache_path(cdir, url)
    try:
        st = cpath.stat()
        if time.time() - st.st_mtime > _cache_ttl_sec():
            _record_cache_stat(cdir, hit=False)
            return False
        if st.st_size <= 0 or st.st_size > min(max_bytes, _cache_max_bytes()):
            _record_cache_stat(cdir, hit=False)
            return False
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cpath, dest)
        try:
            os.utime(cpath, None)
        except OSError:
            pass
        ok = dest.is_file()
        if ok:
            _record_cache_stat(cdir, hit=True, saved_bytes=st.st_size + 4096)
        return ok
    except OSError:
        _record_cache_stat(cdir, hit=False)
        return False


def _save_to_cache(url, src):
    cdir = _cache_dir()
    if cdir is None:
        return
    try:
        st = src.stat()
        if st.st_size <= 0 or st.st_size > _cache_max_bytes():
            return
        cdir.mkdir(parents=True, exist_ok=True)
        cpath = _shared_get_cache_path(cdir, url)
        tmp = cdir / f"{cpath.name}.tmp.{os.getpid()}"
        shutil.copy2(src, tmp)
        os.replace(tmp, cpath)
    except OSError:
        pass


def curl_download(url, dest, timeout, max_bytes, session=None):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if _try_copy_from_cache(url, dest, max_bytes):
        return True, ""
    if session is not None:
        scheme = urllib.parse.urlsplit(url).scheme.lower()
        if scheme not in {"http", "https"}:
            return False, f"unsupported scheme: {scheme}"
        try:
            cookies = getattr(session, "cookies", None)
            if cookies is not None and callable(getattr(cookies, "clear", None)):
                cookies.clear()
            resp = session.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                verify=False,
                stream=True,
            )
            try:
                if int(resp.status_code) >= 400:
                    return False, f"HTTP {resp.status_code}"
                cl = str(resp.headers.get("content-length") or resp.headers.get("Content-Length") or "").strip()
                if cl.isdigit() and int(cl) > max_bytes:
                    return False, f"content-length {cl} exceeds max_bytes {max_bytes}"
                written = 0
                iter_fn = getattr(resp, "iter_content", None)
                with open(dest, "wb") as f:
                    if callable(iter_fn):
                        for chunk in iter_fn(chunk_size=32768):
                            if not chunk:
                                continue
                            written += len(chunk)
                            if written > max_bytes:
                                f.close()
                                try:
                                    dest.unlink(missing_ok=True)
                                except OSError:
                                    pass
                                return False, f"body exceeds max_bytes {max_bytes}"
                            f.write(chunk)
                    else:
                        body = getattr(resp, "content", None) or b""
                        if len(body) > max_bytes:
                            f.close()
                            try:
                                dest.unlink(missing_ok=True)
                            except OSError:
                                pass
                            return False, f"body exceeds max_bytes {max_bytes}"
                        f.write(body)
                ok = dest.is_file()
                if ok:
                    _save_to_cache(url, dest)
                return ok, ""
            finally:
                close_fn = getattr(resp, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass
        except Exception as exc:
            try:
                dest.unlink(missing_ok=True)
            except OSError:
                pass
            return False, str(exc)[:300]

    result = run_bounded([
        "curl", "-fsSL", "--proto", "=http,https", "--max-time", str(timeout),
        "--max-filesize", str(max_bytes), "-o", str(dest), "--", url,
    ], timeout + 5)
    ok = result["exit_code"] == 0 and dest.is_file()
    if ok:
        _save_to_cache(url, dest)
    return ok, result["stderr"]


def source_map_urls(js_url, text):
    matches = re.findall(r"sourceMappingURL=([^\s*]+)", text[-8192:])
    if matches:
        return [urllib.parse.urljoin(js_url, matches[-1].strip("'\""))]
    return [js_url + ".map"]


def iter_scan_files(root):
    count = 0
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            path = Path(base) / name
            if path.suffix.lower() in SKIP_SUFFIXES:
                continue
            try:
                if path.stat().st_size > 16 * 1024 * 1024:
                    continue
            except OSError:
                continue
            yield path
            count += 1
            if count >= MAX_SCAN_FILES:
                return


def _canonical_gcp_json(value):
    """Return canonical JSON for complete supported GCP credential objects."""
    if not isinstance(value, dict):
        return None
    credential_type = value.get("type")
    if credential_type == "service_account":
        required = ("client_email", "private_key", "project_id")
        if not all(isinstance(value.get(key), str) and value[key].strip() for key in required):
            return None
    elif credential_type == "external_account":
        # WIF configuration is useful evidence, but must never be sent to the
        # verifier as though it were a directly usable credential.
        if not isinstance(value.get("audience"), str) or not value["audience"].strip():
            return None
        if not isinstance(value.get("credential_source"), dict):
            return None
    else:
        return None
    canonical = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(canonical) > MAX_GCP_CREDENTIAL_CHARS:
        return None
    return canonical


def _gcp_json_kind(value):
    if not isinstance(value, str) or not value.startswith("{") or len(value) > MAX_GCP_CREDENTIAL_CHARS:
        return None
    try:
        parsed = json.loads(value)
    except (ValueError, TypeError):
        return None
    canonical = _canonical_gcp_json(parsed)
    if canonical is None:
        return None
    return parsed["type"]


def _iter_json_objects(text):
    """Yield balanced JSON-looking objects without regex-matching nested PEM data."""
    stack = []
    in_string = False
    escaped = False
    for index, char in enumerate(text):
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            if len(stack) >= 4096:
                return
            stack.append(index)
        elif char == "}" and stack:
            start = stack.pop()
            if index + 1 - start > MAX_GCP_JSON_SOURCE_CHARS:
                continue
            segment = text[start:index + 1]
            if "service_account" in segment or "external_account" in segment:
                yield segment


def _json_text_variants(text):
    """Expose raw JSON plus JSON embedded in escaped or multiline string literals."""
    queue = [text]
    seen = {text}
    processed = 0
    while queue and processed < 128:
        variant = queue.pop(0)
        processed += 1
        yield variant
        for match in QUOTED_JSON_RE.finditer(variant):
            literal = match.group(0)
            if "service_account" not in literal and "external_account" not in literal:
                continue
            decoded = None
            try:
                if literal.startswith('"'):
                    decoded = json.loads(literal)
                elif literal.startswith("'"):
                    decoded = ast.literal_eval(literal)
                else:
                    # Template literals permit literal newlines. Also expose the
                    # common escaped-JSON form used by generated JavaScript.
                    decoded = literal[1:-1]
                    escaped = decoded.replace('\\"', '"')
                    if escaped != decoded and escaped not in seen:
                        seen.add(escaped)
                        queue.append(escaped)
            except (ValueError, TypeError, SyntaxError, MemoryError):
                pass
            if isinstance(decoded, str) and decoded and decoded not in seen and len(decoded) <= MAX_GCP_JSON_SOURCE_CHARS:
                seen.add(decoded)
                queue.append(decoded)


def _extract_gcp_json_credentials(text):
    found = []
    seen = set()
    for variant in _json_text_variants(text):
        if "service_account" not in variant and "external_account" not in variant:
            continue
        for raw in _iter_json_objects(variant):
            if "service_account" not in raw and "external_account" not in raw:
                continue
            try:
                canonical = _canonical_gcp_json(json.loads(raw))
            except (ValueError, TypeError):
                continue
            if canonical is not None and canonical not in seen:
                seen.add(canonical)
                found.append(canonical)
    return found


def _credential_cap(credential):
    if _gcp_json_kind(credential) in {"service_account", "external_account"}:
        return MAX_GCP_CREDENTIAL_CHARS
    return MAX_CREDENTIAL_CHARS


def _normalize_exact_credential(value):
    if _gcp_json_kind(value) not in {"service_account", "external_account"}:
        return value
    try:
        canonical = _canonical_gcp_json(json.loads(value))
    except (ValueError, TypeError):
        return value
    return canonical or value


def _is_verifiable_credential(credential):
    return (
        credential.startswith(AI_PREFIXES)
        or credential.startswith(("ya29.", "AQ."))
        or _gcp_json_kind(credential) == "service_account"
    )


def _prioritized_candidates(candidates):
    # Python's sort is stable, preserving existing provider order within each tier.
    # Directly usable GCP credentials outrank WIF evidence, which outranks others.
    def priority(item):
        credential = item[0]
        if credential.startswith(("ya29.", "AQ.")) or _gcp_json_kind(credential) == "service_account":
            return 0
        if _gcp_json_kind(credential) == "external_account":
            return 1
        return 2

    return sorted(candidates, key=priority)


def _verification_candidates(cand_slice, verify_limit, page_url):
    """Queue known AI/GCP credentials, excluding external_account/WIF evidence."""
    indices = []
    items = []
    for idx, (credential, source) in enumerate(cand_slice):
        if _is_verifiable_credential(credential) and len(indices) < verify_limit:
            indices.append(idx)
            items.append({
                "provider": "auto",
                "credential": credential[:_credential_cap(credential)],
                "source_url": f"{page_url}#{source[:200]}",
            })
    return indices, items


def extract_credentials(root):
    """Return {credential: first relative source} using known high-signal formats."""
    found = {}
    for path in iter_scan_files(root):
        try:
            if path.stat().st_size > MAX_TEXT_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        source = str(path.relative_to(root))
        for match in CREDENTIAL_RE.finditer(text):
            found.setdefault(match.group(0), source)
        for credential in _extract_gcp_json_credentials(text):
            found.setdefault(credential, source)
    return found


def parse_scanner_credentials(root):
    """Extract exact Secret/Raw values from gitleaks/trufflehog JSON or JSONL."""
    found = {}

    def walk(item, source):
        if isinstance(item, list):
            for value in item:
                walk(value, source)
            return
        if not isinstance(item, dict):
            return
        for key in ("Secret", "Raw"):
            value = item.get(key)
            if isinstance(value, str):
                value = value.strip()
                if 8 <= len(value) <= _credential_cap(value):
                    found.setdefault(_normalize_exact_credential(value), source)
        for key in ("match", "value"):
            value = item.get(key)
            if isinstance(value, str):
                for credential in CREDENTIAL_RE.findall(value):
                    found.setdefault(credential, source)
        for value in item.values():
            if isinstance(value, (dict, list)):
                walk(value, source)

    for path in iter_scan_files(root):
        if path.suffix.lower() not in {".json", ".jsonl", ".log"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:MAX_TEXT_BYTES]
        except OSError:
            continue
        source = str(path.relative_to(root))
        try:
            walk(json.loads(text), source)
            continue
        except (ValueError, TypeError):
            pass
        for line in text.splitlines():
            try:
                walk(json.loads(line), source)
            except (ValueError, TypeError):
                continue
    return found


def verify_credentials_batch(items, timeout=90):
    """Submit candidate credentials in a single batch to SW_VERIFY_URL/v1/verify/batch so
    cred-verifier centrally enforces dedup, jitter, sticky exit routing, and 401 circuit breaking."""
    verify_url = os.environ.get("SW_VERIFY_URL", "").strip()
    if not verify_url or not items:
        return None
    url = verify_url.rstrip("/") + "/v1/verify/batch"
    body = json.dumps({"items": items}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=max(timeout, 30)) as resp:
            parsed = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace"))
            if isinstance(parsed, dict) and isinstance(parsed.get("results"), list):
                return parsed["results"]
    except Exception:
        return None
    return None


def verify_credential(credential, timeout=50):
    result = run_bounded(["sw-verify-cred", "--provider", "auto"], timeout, input_text=credential)
    try:
        parsed = json.loads(result["stdout"].strip())
        if isinstance(parsed, dict):
            return parsed
    except (ValueError, TypeError):
        pass
    return {"valid": False, "billable": False, "detail": "verification unavailable or non-JSON output"}


def harvest(args):
    out = Path(args.out).resolve()
    js_dir = out / "js"
    map_dir = out / "maps"
    src_dir = out / "sources"
    report_dir = out / "reports"
    for directory in (js_dir, map_dir, src_dir, report_dir):
        directory.mkdir(parents=True, exist_ok=True)

    summary = {
        "ok": True,
        "target": args.url,
        "output_dir": str(out),
        "js_downloaded": 0,
        "sourcemaps_downloaded": 0,
        "candidates": [],
        "errors": [],
    }
    deadline = time.monotonic() + args.timeout

    def budget(cap):
        return max(1, min(cap, int(deadline - time.monotonic())))

    session = _new_harvest_session()
    try:
        root_path = out / "root.html"
        ok, error = curl_download(args.url, root_path, budget(45), 4 * 1024 * 1024, session=session)
        if not ok:
            summary["ok"] = False
            summary["errors"].append("root fetch failed: " + error[:300])
            return summary

        parser = AssetHTMLParser()
        parser.feed(root_path.read_text(encoding="utf-8", errors="ignore"))
        script_urls = []
        for raw in parser.urls:
            url = urllib.parse.urljoin(args.url, raw)
            if urllib.parse.urlsplit(url).scheme in {"http", "https"} and url not in script_urls:
                script_urls.append(url)
            if len(script_urls) >= args.max_js:
                break
        for index, snippet in enumerate(parser.inline[:10]):
            (js_dir / f"inline-{index:02d}.js").write_text(snippet, encoding="utf-8")

        downloaded = []
        for url in script_urls:
            if time.monotonic() >= deadline:
                summary["errors"].append("harvest deadline reached during JS downloads")
                break
            dest = js_dir / safe_name(url)
            ok, error = curl_download(url, dest, budget(45), 12 * 1024 * 1024, session=session)
            if ok:
                downloaded.append((url, dest))
            else:
                summary["errors"].append(f"JS fetch failed {url[:180]}: {error[:160]}")
        summary["js_downloaded"] = len(downloaded)

        map_count = 0
        for js_url, js_path in downloaded:
            if map_count >= args.max_maps or time.monotonic() >= deadline:
                break
            try:
                text = js_path.read_text(encoding="utf-8", errors="ignore")[-8192:]
            except OSError:
                continue
            for map_url in source_map_urls(js_url, text):
                map_path = map_dir / safe_name(map_url, ".map")
                ok, _ = curl_download(map_url, map_path, budget(45), 20 * 1024 * 1024, session=session)
                if not ok:
                    continue
                map_count += 1
                source_out = src_dir / hashlib.sha256(map_url.encode("utf-8")).hexdigest()[:16]
                result = run_bounded(["sourcemapper", "-output", str(source_out), "-url", map_url], budget(90))
                if result["exit_code"] != 0:
                    summary["errors"].append("sourcemapper failed: " + result["stderr"][:160])
                break
        summary["sourcemaps_downloaded"] = map_count
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass

    scanners = [
        ("gitleaks", ["gitleaks", "detect", "--no-git", "--source", str(out), "--report-format", "json", "--report-path", str(report_dir / "gitleaks.json"), "--exit-code", "0"]),
        ("trufflehog", ["trufflehog", "filesystem", str(out), "--json", "--no-verification"]),
    ]
    for name, argv in scanners:
        result = run_bounded(argv, budget(240))
        (report_dir / f"{name}.log").write_text(result["stdout"], encoding="utf-8")
        if result["exit_code"] not in (0, 1):
            summary["errors"].append(f"{name} failed: {result['stderr'][:160]}")

    # jsluice accepts individual JavaScript files rather than a directory.
    jsluice_output = []
    for js_path in sorted(js_dir.glob("*.js"))[:args.max_js]:
        result = run_bounded(["jsluice", "secrets", str(js_path)], budget(45))
        jsluice_output.append(result["stdout"])
        if result["exit_code"] not in (0, 1):
            summary["errors"].append(f"jsluice failed for {js_path.name}: {result['stderr'][:160]}")
    (report_dir / "jsluice.jsonl").write_text("\n".join(jsluice_output), encoding="utf-8")

    candidates = extract_credentials(out)
    candidates.update({key: value for key, value in parse_scanner_credentials(report_dir).items() if key not in candidates})
    cand_slice = _prioritized_candidates(candidates.items())[:MAX_REPORT_CANDIDATES]

    verify_url = os.environ.get("SW_VERIFY_URL", "").strip()
    verify_indices = []
    batch_items = []
    if args.verify:
        verify_indices, batch_items = _verification_candidates(cand_slice, args.verify_limit, args.url)

    batch_results = None
    if verify_url and batch_items and time.monotonic() < deadline:
        batch_results = verify_credentials_batch(batch_items, timeout=budget(120))

    verify_map = {}
    verify_count = 0
    if batch_results is not None and len(batch_results) == len(verify_indices):
        for idx, res in zip(verify_indices, batch_results):
            verify_map[idx] = res
        verify_count = len(batch_results)
    elif args.verify:
        for idx in verify_indices:
            if time.monotonic() >= deadline:
                break
            credential, _ = cand_slice[idx]
            verify_map[idx] = verify_credential(credential, timeout=budget(50))
            verify_count += 1

    for idx, (credential, source) in enumerate(cand_slice):
        item = {"credential": credential[:_credential_cap(credential)], "source": source[:500]}
        if idx in verify_map:
            item["verification"] = verify_map[idx]
        summary["candidates"].append(item)
    summary["candidate_count"] = len(candidates)
    summary["verification_attempts"] = verify_count
    summary["errors"] = summary["errors"][:20]
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Public HTTP(S) page to harvest")
    parser.add_argument("--out", default="/tmp/sw-harvest", help="Temporary artifact directory")
    parser.add_argument("--max-js", type=int, default=60, choices=range(1, 201), metavar="1..200")
    parser.add_argument("--max-maps", type=int, default=20, choices=range(0, 81), metavar="0..80")
    parser.add_argument("--timeout", type=int, default=300, choices=range(30, 901), metavar="30..900")
    parser.add_argument("--verify", action="store_true", help="Triage known AI/GCP keys (excluding WIF) with sw-verify-cred")
    parser.add_argument("--verify-limit", type=int, default=12, choices=range(1, 51), metavar="1..50")
    args = parser.parse_args()
    parsed = urllib.parse.urlsplit(args.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        parser.error("--url must be an absolute HTTP(S) URL")
    print(json.dumps(harvest(args), ensure_ascii=False, separators=(",", ":")))


if __name__ == "__main__":
    main()
