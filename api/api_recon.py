#!/usr/bin/env python3
"""
api_recon.py — Full API surface discovery and probing
Usage: python3 api_recon.py https://target.com
"""

import sys
import json
import urllib.request
import concurrent.futures
from urllib.parse import urljoin

COMMON_PATHS = [
    "/swagger.json", "/openapi.json", "/api-docs", "/v1/swagger.json",
    "/swagger-ui.html", "/api/swagger.json", "/docs", "/redoc",
    "/graphql", "/api/graphql", "/v1/graphql", "/graphiql",
    "/api/v1", "/api/v2", "/v1", "/v2", "/rest",
    "/.env", "/.git/config", "/debug", "/actuator", "/actuator/env",
    "/actuator/heapdump", "/server-status", "/admin",
]

def probe(url, timeout=8):
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0",
            "Accept": "application/json, text/html, */*",
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(2000).decode("utf-8", errors="ignore")
            return resp.status, body
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return 0, ""

def check_graphql(base):
    """Try GraphQL introspection."""
    url = urljoin(base, "/graphql")
    query = json.dumps({"query": "{__schema{types{name fields{name}}}}"})
    try:
        req = urllib.request.Request(url, data=query.encode(), headers={
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0",
        })
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())
            if "data" in data and "__schema" in data.get("data", {}):
                return True, data["data"]["__schema"]["types"]
        return False, None
    except Exception:
        return False, None

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <base_url>")
        sys.exit(1)

    base = sys.argv[1].rstrip("/")
    print(f"[*] Probing {base}...", file=sys.stderr)

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as executor:
        futures = {executor.submit(probe, base + path): path for path in COMMON_PATHS}
        for future in concurrent.futures.as_completed(futures):
            path = futures[future]
            status, body = future.result()
            if status == 200:
                results.append((path, status, body[:200]))
                print(f"[+] {status} {path}", file=sys.stderr)

    print(f"\n{'='*60}")
    print(f"DISCOVERED ENDPOINTS ({len(results)})")
    print(f"{'='*60}")
    for path, status, preview in sorted(results):
        print(f"  [{status}] {path}")
        if preview:
            print(f"       {preview[:100]}")

    # GraphQL check
    print(f"\n[*] Checking GraphQL...", file=sys.stderr)
    has_graphql, schema = check_graphql(base)
    if has_graphql:
        print(f"\n{'='*60}")
        print(f"GRAPHQL INTROSPECTION ENABLED")
        print(f"{'='*60}")
        for t in schema[:20]:
            print(f"  {t['name']}: {[f['name'] for f in t.get('fields', [])][:5]}")
    else:
        print("[-] GraphQL not available or introspection disabled", file=sys.stderr)

if __name__ == "__main__":
    main()