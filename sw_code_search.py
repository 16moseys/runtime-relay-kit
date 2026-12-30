#!/usr/bin/env python3
"""sw-code-search: Two-step GitHub code search without burning /search/code quota.

Mode 1 (repository discovery):
  - Given --query, checks explicit repo:/org:/user: qualifiers first;
    otherwise queries anonymous GitHub /search/repositories (diff-friendly,
    no auth required) to discover candidate repos.
  - Given --org or --repo, skips discovery entirely.

Mode 2 (fetch + local scan):
  - Streams codeload.github.com/{owner}/{repo}/tar.gz/{ref} (default HEAD)
    into memory/disk (<= --max-tarball-mb, default 50MB) and scans text files
    with ripgrep / Python regex.
  - Falls back to `git clone --depth=1 --filter=blob:none` for oversized
    tarballs, explicit --ref, or fetch errors.
  - Embedded offline/synthetic tarball tests can inject --codeload-base and
    --github-api-base.

Output is compact JSON bounded by --max-bytes (default 6144) to fit Worker
inline result budgets.
"""

from __future__ import annotations

import argparse
import fnmatch
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

DEFAULT_EXCLUDES = [
    "node_modules/*",
    "*/node_modules/*",
    ".git/*",
    "*/vendor/*",
    "*/dist/*",
    "*/build/*",
    "*.lock",
    "*.min.js",
    "*.map",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.sum",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.webp",
    "*.ico",
    "*.pdf",
    "*.zip",
    "*.gz",
    "*.tar",
    "*.wasm",
    "*.so",
    "*.dll",
    "*.dylib",
    "*.exe",
    "*.bin",
    "*.woff",
    "*.woff2",
    "*.ttf",
    "*.eot",
]

DEFAULT_MAX_REPOS = 10
DEFAULT_MAX_TARBALL_MB = 50
DEFAULT_MAX_MATCHES = 40
DEFAULT_MAX_BYTES = 6144
DEFAULT_TIMEOUT = 25.0

GITHUB_API_BASE = "https://api.github.com"
CODELOAD_BASE = "https://codeload.github.com"


@dataclass
class Match:
    repo: str
    path: str
    line: int
    snippet: str


@dataclass
class ScanState:
    repos_specified: int = 0
    repos_scanned: int = 0
    repos_skipped: int = 0
    used_partial_clone: bool = False
    matches: list[Match] = field(default_factory=list)
    truncated: bool = False
    errors: list[str] = field(default_factory=list)


def extract_qualifiers(query: str) -> tuple[list[str], list[str]]:
    """Extract repo:owner/name and org:/user: qualifier targets from a query."""
    repos: list[str] = []
    orgs: list[str] = []
    for m in re.finditer(r"(?:^|\s)repo:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", query or ""):
        val = m.group(1).strip("/")
        if val and "/" in val and val not in repos:
            repos.append(val)
    for m in re.finditer(r"(?:^|\s)(?:org|user):([A-Za-z0-9_.-]+)", query or ""):
        val = m.group(1).strip("/")
        if val and val not in orgs:
            orgs.append(val)
    return repos, orgs


def strip_qualifiers(query: str) -> str:
    q = re.sub(r"(?:^|\s)(?:repo|org|user|path|file):[^\s]+", " ", query or "", flags=re.IGNORECASE)
    return " ".join(q.split())


def http_get_bytes(
    url: str,
    *,
    accept: str = "application/vnd.github+json",
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int | None = None,
    user_agent: str = "scopeweaver-sw-code-search/1.0",
) -> tuple[int, dict[str, str], bytes]:
    headers = {
        "Accept": accept,
        "User-Agent": user_agent,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        status = resp.getcode()
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f"response exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return status, hdrs, b"".join(chunks)


def discover_repos(
    query: str,
    *,
    api_base: str = GITHUB_API_BASE,
    max_repos: int = DEFAULT_MAX_REPOS,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[str]:
    explicit_repos, orgs = extract_qualifiers(query)
    repos: list[str] = []

    def add_repo(full_name: str) -> None:
        clean = (full_name or "").strip().strip("/")
        if clean and clean.count("/") == 1 and clean not in repos:
            repos.append(clean)

    for r in explicit_repos:
        add_repo(r)
        if len(repos) >= max_repos:
            return repos[:max_repos]

    base = api_base.rstrip("/")
    for org in orgs:
        if len(repos) >= max_repos:
            break
        url = f"{base}/orgs/{urllib.parse.quote(org, safe='')}/repos?per_page={max_repos}&sort=updated"
        try:
            _, _, raw = http_get_bytes(url, timeout=timeout)
            arr = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict):
                        add_repo(str(item.get("full_name", "")))
                    if len(repos) >= max_repos:
                        break
            continue
        except Exception:
            pass
        url = f"{base}/users/{urllib.parse.quote(org, safe='')}/repos?per_page={max_repos}&sort=updated"
        try:
            _, _, raw = http_get_bytes(url, timeout=timeout)
            arr = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(arr, list):
                for item in arr:
                    if isinstance(item, dict):
                        add_repo(str(item.get("full_name", "")))
                    if len(repos) >= max_repos:
                        break
        except Exception:
            pass

    if len(repos) < max_repos:
        cleaned_q = strip_qualifiers(query).strip()
        if not cleaned_q and not repos and not explicit_repos and not orgs:
            cleaned_q = query.strip()
        if cleaned_q:
            url = f"{base}/search/repositories?q={urllib.parse.quote(cleaned_q)}&per_page={max_repos - len(repos)}"
            _, _, raw = http_get_bytes(url, timeout=timeout)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            for item in data.get("items", []) if isinstance(data, dict) else []:
                if isinstance(item, dict):
                    add_repo(str(item.get("full_name", "")))
                if len(repos) >= max_repos:
                    break

    return repos[:max_repos]


def is_excluded(rel_path: str, excludes: list[str]) -> bool:
    rel_path = rel_path.lstrip("./")
    base = os.path.basename(rel_path)
    for pat in excludes:
        pat = pat.strip()
        if not pat:
            continue
        if fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(base, pat):
            return True
        if pat.startswith("*/") and fnmatch.fnmatch(rel_path, pat[2:]):
            return True
    return False


def is_included(rel_path: str, includes: list[str]) -> bool:
    if not includes:
        return True
    return any(fnmatch.fnmatch(rel_path, p) or fnmatch.fnmatch(os.path.basename(rel_path), p) for p in includes)


def scan_text_bytes(
    repo: str,
    rel_path: str,
    content: bytes,
    regex: re.Pattern[str] | None,
    *,
    max_matches: int,
    state: ScanState,
) -> None:
    if len(state.matches) >= max_matches:
        state.truncated = True
        return
    if len(content) > 2 * 1024 * 1024:
        content = content[: 2 * 1024 * 1024]
    if b"\x00" in content[:4096]:
        return
    text = content.decode("utf-8", errors="replace")
    if regex is None:
        state.matches.append(Match(repo=repo, path=rel_path, line=1, snippet=text.splitlines()[0][:200] if text.splitlines() else ""))
        return
    for lineno, line in enumerate(text.splitlines(), 1):
        if regex.search(line):
            state.matches.append(Match(repo=repo, path=rel_path, line=lineno, snippet=line.strip()[:220]))
            if len(state.matches) >= max_matches:
                state.truncated = True
                return


def scan_tarball_bytes(
    repo: str,
    tar_bytes: bytes,
    regex: re.Pattern[str] | None,
    excludes: list[str],
    includes: list[str],
    max_matches: int,
    state: ScanState,
) -> None:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            parts = member.name.split("/", 1)
            rel_path = parts[1] if len(parts) == 2 else member.name
            if not rel_path or is_excluded(rel_path, excludes) or not is_included(rel_path, includes):
                continue
            if member.size > 2 * 1024 * 1024:
                continue
            f = tf.extractfile(member)
            if f is None:
                continue
            content = f.read()
            scan_text_bytes(repo, rel_path, content, regex, max_matches=max_matches, state=state)
            if len(state.matches) >= max_matches:
                state.truncated = True
                return


def scan_with_rg_dir(
    repo: str,
    root_dir: str,
    pattern: str | None,
    excludes: list[str],
    includes: list[str],
    max_matches: int,
    state: ScanState,
    timeout: float,
) -> None:
    rg_bin = shutil.which("rg")
    if rg_bin:
        cmd = [rg_bin, "--no-heading", "--line-number", "--color=never", "--max-count=5"]
        for inc in includes:
            cmd.extend(["-g", inc])
        for exc in excludes:
            cmd.extend(["-g", f"!{exc}"])
        if pattern:
            cmd.extend(["-e", pattern, "."])
        else:
            cmd.extend(["--files", "."])
        try:
            proc = subprocess.run(
                cmd,
                cwd=root_dir,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            lines = (proc.stdout or "").splitlines()
            for line in lines:
                if len(state.matches) >= max_matches:
                    state.truncated = True
                    break
                if pattern:
                    m = re.match(r"^([^:]+):(\d+):(.*)$", line)
                    if not m:
                        continue
                    rel_path, lineno_s, snippet = m.group(1).lstrip("./"), int(m.group(2)), m.group(3).strip()[:220]
                else:
                    rel_path, lineno_s, snippet = line.lstrip("./"), 1, ""
                if is_excluded(rel_path, excludes) or not is_included(rel_path, includes):
                    continue
                state.matches.append(Match(repo=repo, path=rel_path, line=lineno_s, snippet=snippet))
            return
        except Exception as exc:
            state.errors.append(f"{repo}: rg error: {exc}")

    # Pure Python fallback
    regex = re.compile(pattern) if pattern else None
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if not is_excluded(os.path.join(os.path.relpath(dirpath, root_dir), d) + "/x", excludes)]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel_path = os.path.relpath(full, root_dir).replace(os.sep, "/")
            if is_excluded(rel_path, excludes) or not is_included(rel_path, includes):
                continue
            try:
                if os.path.getsize(full) > 2 * 1024 * 1024:
                    continue
                with open(full, "rb") as fh:
                    content = fh.read()
                scan_text_bytes(repo, rel_path, content, regex, max_matches=max_matches, state=state)
            except OSError:
                continue
            if len(state.matches) >= max_matches:
                state.truncated = True
                return


def scan_repo(
    repo: str,
    regex: re.Pattern[str] | None,
    raw_pattern: str | None,
    *,
    codeload_base: str,
    ref: str,
    strategy: str,
    excludes: list[str],
    includes: list[str],
    max_tarball_mb: int,
    max_matches: int,
    timeout: float,
    state: ScanState,
) -> None:
    max_bytes = max_tarball_mb * 1024 * 1024
    codeload_repo = repo.strip("/")
    tarball_url = f"{codeload_base.rstrip('/')}/{codeload_repo}/tar.gz/{urllib.parse.quote(ref or 'HEAD')}"

    if strategy in ("auto", "tarball"):
        try:
            _, _, tar_bytes = http_get_bytes(
                tarball_url,
                accept="application/x-gzip",
                timeout=timeout,
                max_bytes=max_bytes,
            )
            scan_tarball_bytes(repo, tar_bytes, regex, excludes, includes, max_matches, state)
            state.repos_scanned += 1
            return
        except Exception as exc:
            if strategy == "tarball":
                state.errors.append(f"{repo}: {exc}")
                state.repos_skipped += 1
                return
            if len(state.errors) < 8:
                state.errors.append(f"{repo}: tarball fallback ({str(exc)[:100]})")

    # Partial clone fallback
    git_bin = shutil.which("git")
    if not git_bin:
        state.errors.append(f"{repo}: git not available for partial clone")
        state.repos_skipped += 1
        return
    with tempfile.TemporaryDirectory(prefix="sw-code-search-") as tmpdir:
        clone_url = f"https://github.com/{repo}.git"
        cmd = [git_bin, "clone", "--depth=1", "--filter=blob:none", "--no-tags"]
        if ref and ref != "HEAD":
            cmd.extend(["--branch", ref])
        cmd.extend([clone_url, tmpdir])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
            if proc.returncode != 0:
                # Retry without partial filter if remote rejects
                cmd = [git_bin, "clone", "--depth=1", "--no-tags", clone_url, tmpdir]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
            if proc.returncode != 0:
                state.errors.append(f"{repo}: git clone failed: {(proc.stderr or proc.stdout).strip()[:160]}")
                state.repos_skipped += 1
                return
            state.used_partial_clone = True
            scan_with_rg_dir(repo, tmpdir, raw_pattern, excludes, includes, max_matches, state, timeout)
            state.repos_scanned += 1
        except Exception as exc:
            state.errors.append(f"{repo}: git clone error: {exc}")
            state.repos_skipped += 1


def serialize_compact(
    repos: list[str],
    state: ScanState,
    *,
    max_bytes: int,
    elapsed_ms: int,
) -> str:
    base_errors = state.errors[:6]
    out_matches: list[Match] = []
    truncated = state.truncated

    def build_bytes(ms: list[Match], errs: list[str], trunc: bool) -> bytes:
        payload = {
            "ok": state.repos_scanned > 0 or (not base_errors and len(repos) == 0),
            "repos": repos,
            "repos_scanned": state.repos_scanned,
            "matches": [
                {"repo": m.repo, "path": m.path, "line": m.line, "snippet": m.snippet}
                for m in ms
            ],
            "truncated": trunc,
            "partial_clone": state.used_partial_clone,
            "elapsed_ms": elapsed_ms,
        }
        if errs:
            payload["errors"] = errs
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    # Binary/linear trim to stay strictly within max_bytes
    for m in state.matches:
        trial = out_matches + [m]
        raw = build_bytes(trial, base_errors, truncated)
        if len(raw) <= max_bytes:
            out_matches = trial
            continue
        # Try shortening snippet first
        short_snippet = m.snippet[:64]
        short_m = Match(repo=m.repo, path=m.path[:120], line=m.line, snippet=short_snippet)
        trial2 = out_matches + [short_m]
        raw2 = build_bytes(trial2, base_errors, True)
        if len(raw2) <= max_bytes:
            out_matches = trial2
        truncated = True
        break

    while True:
        raw = build_bytes(out_matches, base_errors, truncated)
        if len(raw) <= max_bytes or not out_matches:
            break
        # Drop last match to fit budget
        out_matches = out_matches[:-1]
        truncated = True
        base_errors = base_errors[:2]

    if len(raw) > max_bytes:
        # Last resort: minimal JSON
        minimal = {
            "ok": True,
            "repos": [],
            "repos_scanned": state.repos_scanned,
            "matches": [],
            "truncated": True,
            "partial_clone": state.used_partial_clone,
            "elapsed_ms": elapsed_ms,
        }
        raw = json.dumps(minimal, separators=(",", ":")).encode("utf-8")
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]

    return raw.decode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sw-code-search", description="Two-step GitHub code search (repo discovery + codeload/partial clone + rg)")
    parser.add_argument("pattern", nargs="?", default=None, help="Regex pattern to search")
    parser.add_argument("-e", "--pattern", dest="patterns", action="append", default=[], help="Regex pattern (repeatable)")
    parser.add_argument("--query", default="", help="Repo discovery query (extracts repo:/org:/user:, else anonymous /search/repositories)")
    parser.add_argument("--repo", action="append", default=[], help="Explicit owner/repo (repeatable)")
    parser.add_argument("--org", action="append", default=[], help="Explicit GitHub org/user (repeatable)")
    parser.add_argument("--ref", default="HEAD", help="Git ref for codeload/partial clone (default HEAD)")
    parser.add_argument("--strategy", choices=["auto", "tarball", "git"], default="auto")
    parser.add_argument("--include", action="append", default=[], help="Include glob (repeatable)")
    parser.add_argument("--exclude-pattern", action="append", default=[], help="Exclude glob (repeatable)")
    parser.add_argument("--max-repos", type=int, default=DEFAULT_MAX_REPOS)
    parser.add_argument("--max-tarball-mb", type=int, default=DEFAULT_MAX_TARBALL_MB)
    parser.add_argument("--max-matches", type=int, default=DEFAULT_MAX_MATCHES)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    default_api_base = os.environ.get("SW_GITHUB_API_BASE") or os.environ.get("SW_GITHUB_API_URL") or GITHUB_API_BASE
    parser.add_argument("--github-api-base", default=default_api_base)
    parser.add_argument("--codeload-base", default=os.environ.get("SW_CODELOAD_BASE", CODELOAD_BASE))
    parser.add_argument("--list-repos", action="store_true", help="Only discover repos and return list")
    args = parser.parse_args(argv)

    started = time.monotonic()
    patterns = list(args.patterns)
    if args.pattern:
        patterns.insert(0, args.pattern)
    raw_pattern = "|".join(f"(?:{p})" for p in patterns) if patterns else None
    regex = None
    if raw_pattern:
        try:
            regex = re.compile(raw_pattern)
        except re.error as exc:
            print(json.dumps({"ok": False, "error": f"invalid regex: {exc}"}))
            return 2

    excludes = list(DEFAULT_EXCLUDES) + list(args.exclude_pattern)
    includes = list(args.include)
    max_repos = max(1, int(args.max_repos))
    max_matches = max(1, int(args.max_matches))
    max_bytes = max(256, int(args.max_bytes))

    repos: list[str] = []
    errors: list[str] = []

    def add_repo(r: str) -> None:
        r = r.strip().strip("/")
        if r and r.count("/") == 1 and r not in repos:
            repos.append(r)

    for r in args.repo:
        add_repo(r)
    for org in args.org:
        if len(repos) >= max_repos:
            break
        try:
            discovered = discover_repos(f"org:{org}", api_base=args.github_api_base, max_repos=max_repos - len(repos), timeout=args.timeout)
            for r in discovered:
                add_repo(r)
        except Exception as exc:
            errors.append(f"org {org}: {exc}")

    if args.query and len(repos) < max_repos:
        try:
            discovered = discover_repos(args.query, api_base=args.github_api_base, max_repos=max_repos - len(repos), timeout=args.timeout)
            for r in discovered:
                add_repo(r)
        except Exception as exc:
            errors.append(f"query: {exc}")

    repos = repos[:max_repos]
    state = ScanState(repos_specified=len(repos), errors=errors)

    if args.list_repos or (not raw_pattern and not repos):
        elapsed_ms = int((time.monotonic() - started) * 1000)
        print(serialize_compact(repos, state, max_bytes=max_bytes, elapsed_ms=elapsed_ms))
        return 0

    for repo in repos:
        if len(state.matches) >= max_matches:
            state.truncated = True
            break
        scan_repo(
            repo,
            regex,
            raw_pattern,
            codeload_base=args.codeload_base,
            ref=args.ref,
            strategy=args.strategy,
            excludes=excludes,
            includes=includes,
            max_tarball_mb=max(1, int(args.max_tarball_mb)),
            max_matches=max_matches,
            timeout=args.timeout,
            state=state,
        )

    elapsed_ms = int((time.monotonic() - started) * 1000)
    print(serialize_compact(repos, state, max_bytes=max_bytes, elapsed_ms=elapsed_ms))
    return 0 if (state.repos_scanned > 0 or not state.errors) else 1


if __name__ == "__main__":
    raise SystemExit(main())
