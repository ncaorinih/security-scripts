#!/usr/bin/env python3
"""
js_endpoint_extractor.py — Extract API endpoints from JavaScript files
Usage: python3 js_endpoint_extractor.py https://target.com/app.js
       python3 js_endpoint_extractor.py https://target.com/ (crawls all JS)
"""

import sys
import re
import urllib.request
import concurrent.futures
from urllib.parse import urljoin, urlparse

# Patterns that indicate API calls
PATTERNS = [
    r'(?:fetch|axios|XMLHttpRequest|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*["\x27]([^"\x27]+)["\x27]',
    r'["\x27](/api/[^"\x27]+)["\x27]',
    r'["\x27](/v[0-9]+/[^"\x27]+)["\x27]',
    r'url\s*[:=]\s*["\x27]([^"\x27]+)["\x27]',
    r'endpoint\s*[:=]\s*["\x27]([^"\x27]+)["\x27]',
    r'baseURL\s*[:=]\s*["\x27]([^"\x27]+)["\x27]',
    r'["\x27](/graphql)["\x27]',
    r'["\x27](/rest/[^"\x27]+)["\x27]',
]

# Sensitive patterns in JS
SENSITIVE = [
    r'(?:api[_-]?key|apikey|secret|token|password|passwd|bearer)\s*[:=]\s*["\x27]([^"\x27]{8,})["\x27]',
    r'["\x27]([a-zA-Z0-9_-]{32,})["\x27]',
    r'AKIA[A-Z0-9]{16}',
    r'sk-[a-zA-Z0-9]{20,}',
    r'ghp_[a-zA-Z0-9]{36}',
]

def fetch(url, timeout=15):
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="ignore")
    except Exception:
        return ""

def extract_endpoints(js_content):
    endpoints = set()
    for pattern in PATTERNS:
        for match in re.finditer(pattern, js_content):
            ep = match.group(1)
            if ep and not ep.startswith("data:") and len(ep) > 2:
                endpoints.add(ep)
    return endpoints

def extract_sensitive(js_content):
    findings = []
    for pattern in SENSITIVE:
        for match in re.finditer(pattern, js_content, re.IGNORECASE):
            findings.append(match.group(0)[:100])
    return findings

def find_js_urls(html, base_url):
    """Find all JS file URLs in HTML."""
    js_urls = set()
    for match in re.finditer(r'<script[^>]+src=["\x27]([^"\x27]+)["\x27]', html):
        src = match.group(1)
        if src.startswith("http"):
            js_urls.add(src)
        elif src.startswith("//"):
            js_urls.add("https:" + src)
        elif src.startswith("/"):
            js_urls.add(urljoin(base_url, src))
        else:
            js_urls.add(urljoin(base_url, src))
    return js_urls

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <url>")
        sys.exit(1)

    target = sys.argv[1]
    print(f"[*] Fetching {target}...", file=sys.stderr)

    html = fetch(target)
    if not html:
        print("[-] Failed to fetch target", file=sys.stderr)
        sys.exit(1)

    js_urls = find_js_urls(html, target)
    if not js_urls:
        # Maybe it's a JS file directly
        js_urls = {target}

    print(f"[*] Found {len(js_urls)} JS files", file=sys.stderr)

    all_endpoints = set()
    all_sensitive = []

    def process_js(url):
        content = fetch(url)
        if not content:
            return set(), []
        return extract_endpoints(content), extract_sensitive(content)

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(process_js, url) for url in js_urls]
        for future in concurrent.futures.as_completed(futures):
            eps, sens = future.result()
            all_endpoints |= eps
            all_sensitive.extend(sens)

    print(f"\n{'='*60}")
    print(f"ENDPOINTS ({len(all_endpoints)})")
    print(f"{'='*60}")
    for ep in sorted(all_endpoints):
        print(f"  {ep}")

    if all_sensitive:
        print(f"\n{'='*60}")
        print(f"POTENTIAL SECRETS ({len(all_sensitive)})")
        print(f"{'='*60}")
        for s in all_sensitive:
            print(f"  {s}")
    else:
        print(f"\n[*] No secrets found in JS")

if __name__ == "__main__":
    main()