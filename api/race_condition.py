#!/usr/bin/env python3
"""
race_condition.py — TOCTOU race condition tester via parallel requests
Usage: python3 race_condition.py https://target.com/api/redeem --token TOKEN --data '{"code":"FREE"}' --threads 20
"""

import sys
import json
import urllib.request
import concurrent.futures
import time

def send_request(url, token, data, method="POST"):
    headers = {"User-Agent": "Mozilla/5.0", "Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(500).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode("utf-8", errors="ignore")
    except Exception as e:
        return 0, str(e)[:100]

def race_test(url, token, data, threads=20):
    """Fire N simultaneous requests to test for race conditions."""
    print(f"[*] Firing {threads} concurrent requests to {url}")
    print(f"[*] Data: {data}")
    print(f"[*] Token: {token[:20]}...")

    results = []
    barrier = concurrent.futures.ThreadPoolExecutor(max_workers=threads)

    # Use threading.Barrier for true simultaneity
    import threading
    barrier = threading.Barrier(threads)

    def worker():
        barrier.wait()  # All threads wait here, then fire simultaneously
        return send_request(url, token, data)

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(worker) for _ in range(threads)]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())

    # Analyze
    statuses = {}
    for status, body in results:
        statuses[status] = statuses.get(status, 0) + 1

    print(f"\n{'='*60}")
    print(f"RACE CONDITION ANALYSIS")
    print(f"{'='*60}")
    print(f"  Status distribution:")
    for status, count in sorted(statuses.items()):
        print(f"    {status}: {count}/{threads}")

    # Check for multiple successes (race condition indicator)
    success_count = statuses.get(200, 0) + statuses.get(201, 0)
    if success_count > 1:
        print(f"\n  [!] POTENTIAL RACE CONDITION: {success_count} successful responses")
        print(f"  [!] Multiple requests succeeded — check if resources were duplicated")
        for i, (status, body) in enumerate(results):
            if status in (200, 201):
                print(f"    [{i}] {status}: {body[:100]}")
    elif success_count == 1:
        print(f"\n  [*] Single success — no race condition detected")
    else:
        print(f"\n  [-] No successful requests")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <url> --token TOKEN --data JSON --threads N")
        sys.exit(1)

    url = sys.argv[1]
    token = ""
    data = {}
    threads = 20

    args = sys.argv[2:]
    i = 0
    while i < len(args):
        if args[i] == "--token" and i + 1 < len(args):
            token = args[i + 1]; i += 2
        elif args[i] == "--data" and i + 1 < len(args):
            data = json.loads(args[i + 1]); i += 2
        elif args[i] == "--threads" and i + 1 < len(args):
            threads = int(args[i + 1]); i += 2
        else:
            i += 1

    race_test(url, token, data, threads)