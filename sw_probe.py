#!/usr/bin/env python3
"""sw-probe: Lightweight batch HTTP/HTTPS prober with Chrome TLS/H2 fingerprint.

Replaces Go `httpx` in sw-lite workers so bulk liveness, status-code, title,
and header probing uses `curl_cffi` Chrome impersonation (avoiding Go TLS WAF
blocks) while respecting HTTP_PROXY/HTTPS_PROXY/ALL_PROXY automatically.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import html
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request

try:
    from curl_cffi import requests as _cffi_requests
except ImportError:
    _cffi_requests = None

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
WS_RE = re.compile(r"\s+")
MAX_BODY_BYTES = 256 * 1024
_BINARY_CT_PREFIXES = ("image/", "video/", "audio/", "font/")
_BINARY_CT_EXACT = frozenset({
    "application/octet-stream",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-bzip2",
    "application/x-xz",
    "application/x-7z-compressed",
    "application/x-rar-compressed",
    "application/pdf",
    "application/wasm",
    "application/java-archive",
    "application/vnd.android.package-archive",
})

_thread_local = threading.local()
_sessions_lock = threading.Lock()
_active_sessions: list = []


def _get_thread_session(impersonate: str):
    session_cls = getattr(_cffi_requests, "Session", None)
    if session_cls is None:
        return None
    sess = getattr(_thread_local, "session", None)
    sess_imp = getattr(_thread_local, "impersonate", None)
    if sess is not None and sess_imp == impersonate:
        return sess
    if sess is not None:
        try:
            sess.close()
        except Exception:
            pass
    sess = session_cls(impersonate=impersonate)
    _thread_local.session = sess
    _thread_local.impersonate = impersonate
    with _sessions_lock:
        _active_sessions.append(sess)
    return sess


def close_sessions() -> None:
    with _sessions_lock:
        sessions = list(_active_sessions)
        _active_sessions.clear()
    for sess in sessions:
        try:
            sess.close()
        except Exception:
            pass
    if hasattr(_thread_local, "session"):
        _thread_local.session = None
        _thread_local.impersonate = None


def is_binary_content_type(content_type: str) -> bool:
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if not ct:
        return False
    if ct in _BINARY_CT_EXACT:
        return True
    return ct.startswith(_BINARY_CT_PREFIXES)


def _read_cffi_bounded(resp, max_bytes: int) -> bytes:
    iter_fn = getattr(resp, "iter_content", None)
    if callable(iter_fn):
        buf = bytearray()
        for chunk in iter_fn(chunk_size=16384):
            if not chunk:
                continue
            rem = max_bytes - len(buf)
            if rem <= 0:
                break
            buf.extend(chunk[:rem])
            if len(buf) >= max_bytes:
                break
        return bytes(buf)
    return (getattr(resp, "content", None) or b"")[:max_bytes]


def extract_title(body: str) -> str:
    if not body:
        return ""
    m = TITLE_RE.search(body[:65536])
    if not m:
        return ""
    title = html.unescape(m.group(1))
    return WS_RE.sub(" ", title).strip()[:160]


def normalize_target(raw: str, path_suffix: str = "") -> tuple[str, bool]:
    """Returns (url, is_bare_host)."""
    s = raw.strip()
    if not s or s.startswith("#"):
        return "", False
    bare = not (s.startswith("http://") or s.startswith("https://"))
    url = f"https://{s}" if bare else s
    if path_suffix:
        if not path_suffix.startswith("/"):
            path_suffix = "/" + path_suffix
        url = url.rstrip("/") + path_suffix
    return url, bare


def parse_code_set(raw: str | None) -> set[int]:
    if not raw:
        return set()
    out: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if part.isdigit():
            out.add(int(part))
    return out


def parse_headers(items: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in items or []:
        if ":" in item:
            k, v = item.split(":", 1)
            k = k.strip()
            if k:
                headers[k] = v.strip()
    return headers


def _fetch_once(
    url: str,
    method: str,
    headers: dict[str, str],
    timeout: float,
    follow_redirects: bool,
    impersonate: str,
    verify_tls: bool,
) -> dict:
    t0 = time.monotonic()
    if _cffi_requests is not None:
        sess = _get_thread_session(impersonate)
        if sess is not None:
            cookies = getattr(sess, "cookies", None)
            if cookies is not None and callable(getattr(cookies, "clear", None)):
                cookies.clear()
            resp = sess.request(
                method=method,
                url=url,
                headers=headers or None,
                timeout=timeout,
                allow_redirects=follow_redirects,
                verify=verify_tls,
                stream=True,
            )
        else:
            resp = _cffi_requests.request(
                method=method,
                url=url,
                headers=headers or None,
                timeout=timeout,
                allow_redirects=follow_redirects,
                impersonate=impersonate,
                verify=verify_tls,
                stream=True,
            )
        try:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            content_type = hdrs.get("content-type", "").split(";")[0].strip()
            if method.upper() == "HEAD" or is_binary_content_type(content_type):
                raw_bytes = b""
            else:
                raw_bytes = _read_cffi_bounded(resp, MAX_BODY_BYTES)
            text = raw_bytes.decode("utf-8", errors="replace")
            cl_hdr = hdrs.get("content-length", "")
            content_length = int(cl_hdr) if cl_hdr.isdigit() else len(raw_bytes)
            return {
                "url": url,
                "final_url": str(resp.url),
                "status": int(resp.status_code),
                "title": extract_title(text),
                "server": hdrs.get("server", ""),
                "content_type": content_type,
                "content_length": content_length,
                "location": hdrs.get("location", ""),
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }
        finally:
            close_fn = getattr(resp, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

    # Fallback to stdlib urllib when curl_cffi is unavailable (e.g. local unit tests).
    ctx = None
    if not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            return None

    handlers = []
    if ctx is not None:
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    if not follow_redirects:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            content_type = hdrs.get("content-type", "").split(";")[0].strip()
            if method.upper() == "HEAD" or is_binary_content_type(content_type):
                raw_bytes = b""
            else:
                raw_bytes = resp.read(MAX_BODY_BYTES)
            text = raw_bytes.decode("utf-8", errors="replace")
            cl_hdr = hdrs.get("content-length", "")
            content_length = int(cl_hdr) if cl_hdr.isdigit() else len(raw_bytes)
            return {
                "url": url,
                "final_url": resp.geturl(),
                "status": int(resp.status),
                "title": extract_title(text),
                "server": hdrs.get("server", ""),
                "content_type": content_type,
                "content_length": content_length,
                "location": hdrs.get("location", ""),
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
            }
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        content_type = hdrs.get("content-type", "").split(";")[0].strip()
        if method.upper() == "HEAD" or is_binary_content_type(content_type) or not e.fp:
            raw_bytes = b""
        else:
            raw_bytes = e.read(MAX_BODY_BYTES)
        text = raw_bytes.decode("utf-8", errors="replace")
        cl_hdr = hdrs.get("content-length", "")
        content_length = int(cl_hdr) if cl_hdr.isdigit() else len(raw_bytes)
        return {
            "url": url,
            "final_url": e.geturl() or url,
            "status": int(e.code),
            "title": extract_title(text),
            "server": hdrs.get("server", ""),
            "content_type": content_type,
            "content_length": content_length,
            "location": hdrs.get("location", ""),
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }


def probe_target(
    raw: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    follow_redirects: bool = False,
    impersonate: str = "chrome",
    verify_tls: bool = False,
    http_fallback: bool = True,
    path_suffix: str = "",
) -> dict | None:
    url, bare = normalize_target(raw, path_suffix=path_suffix)
    if not url:
        return None
    hdrs = headers or {}
    try:
        return _fetch_once(url, method, hdrs, timeout, follow_redirects, impersonate, verify_tls)
    except Exception:
        if bare and http_fallback and url.startswith("https://"):
            http_url = "http://" + url[len("https://"):]
            try:
                return _fetch_once(http_url, method, hdrs, timeout, follow_redirects, impersonate, verify_tls)
            except Exception:
                return None
        return None


def format_line(res: dict) -> str:
    parts = [res["url"], f"[{res['status']}]"]
    if res.get("title"):
        parts.append(f"[{res['title']}]")
    if res.get("server"):
        parts.append(f"[{res['server']}]")
    parts.append(f"[{res['content_length']}B]")
    if res.get("location"):
        parts.append(f"[-> {res['location']}]")
    elif res.get("final_url") and res["final_url"] != res["url"]:
        parts.append(f"[-> {res['final_url']}]")
    return " ".join(parts)


def collect_targets(args: argparse.Namespace) -> list[str]:
    targets: list[str] = []
    seen: set[str] = set()

    def add(line: str) -> None:
        s = line.strip()
        if s and not s.startswith("#") and s not in seen:
            seen.add(s)
            targets.append(s)

    for t in args.targets:
        add(t)
    if args.list:
        with open(args.list, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                add(line)
    if not targets and not sys.stdin.isatty():
        for line in sys.stdin:
            add(line)
    return targets


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sw-probe",
        description="Batch HTTP/HTTPS prober using curl_cffi Chrome TLS/H2 fingerprint.",
    )
    p.add_argument("targets", nargs="*", help="Target hosts or URLs (also reads stdin when omitted)")
    p.add_argument("-l", "--list", help="File containing one host/URL per line")
    p.add_argument("-c", "--concurrency", type=int, default=16, help="Max concurrent probes (default: 16)")
    p.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout seconds (default: 10)")
    p.add_argument("-X", "--method", default="GET", help="HTTP method (default: GET)")
    p.add_argument("-H", "--header", action="append", default=[], help="Custom header 'Key: Value' (repeatable)")
    p.add_argument("--path", default="", help="Optional path suffix appended to every target")
    p.add_argument("-L", "-fr", "--follow-redirects", action="store_true", help="Follow HTTP redirects")
    p.add_argument("-mc", "--match-code", default="", help="Only emit matching status codes (comma-separated)")
    p.add_argument("-fc", "--filter-code", default="", help="Exclude status codes (comma-separated)")
    p.add_argument("--impersonate", default=os.environ.get("SW_PROBE_IMPERSONATE", "chrome"), help="curl_cffi browser profile (default: chrome)")
    p.add_argument("--verify-tls", action="store_true", help="Enforce TLS certificate verification")
    p.add_argument("--no-http-fallback", action="store_true", help="Do not fall back to http:// for bare hosts when https:// fails")
    p.add_argument("--json", action="store_true", help="Emit JSONL instead of compact text lines")
    # Compatibility no-op flags for smooth transition from httpx muscle memory.
    p.add_argument("-sc", "--status-code", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--title", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--silent", action="store_true", help=argparse.SUPPRESS)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = collect_targets(args)
    if not targets:
        return 0

    headers = parse_headers(args.header)
    match_codes = parse_code_set(args.match_code)
    filter_codes = parse_code_set(args.filter_code)
    concurrency = max(1, min(args.concurrency, len(targets), 64))

    def _run(raw: str) -> dict | None:
        return probe_target(
            raw,
            method=args.method.upper(),
            headers=headers,
            timeout=args.timeout,
            follow_redirects=args.follow_redirects,
            impersonate=args.impersonate,
            verify_tls=args.verify_tls,
            http_fallback=not args.no_http_fallback,
            path_suffix=args.path,
        )

    try:
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futures = [pool.submit(_run, t) for t in targets]
            for fut in as_completed(futures):
                res = fut.result()
                if not res:
                    continue
                code = res["status"]
                if match_codes and code not in match_codes:
                    continue
                if filter_codes and code in filter_codes:
                    continue
                if args.json:
                    print(json.dumps(res, ensure_ascii=False), flush=True)
                else:
                    print(format_line(res), flush=True)
    finally:
        close_sessions()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
