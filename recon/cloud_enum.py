#!/usr/bin/env python3
"""
cloud_enum.py — Cloud misconfiguration checker (S3, Firebase, etc.)
Usage: python3 cloud_enum.py target.com
"""

import sys
import json
import urllib.request
import concurrent.futures

def check_s3(bucket, region="us-east-1"):
    url = f"https://{bucket}.s3.{region}.amazonaws.com/?list-type=2"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read(2000).decode("utf-8", errors="ignore")
            if "ListBucketResult" in body:
                return True, body[:500]
        return False, ""
    except Exception:
        return False, ""

def check_firebase(project):
    url = f"https://{project}.firebaseio.com/.json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = resp.read(500).decode("utf-8", errors="ignore")
            if body.strip() not in ("null", ""):
                return True, body[:300]
        return False, ""
    except Exception:
        return False, ""

def check_github(org):
    url = f"https://api.github.com/orgs/{org}/repos?per_page=100"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            repos = json.loads(resp.read())
            return True, [r["name"] for r in repos[:10]]
    except Exception:
        return False, []

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <domain_or_org>")
        sys.exit(1)

    target = sys.argv[1].lower().strip()
    print(f"[*] Cloud enumeration for {target}")
    print(f"{'='*60}")

    # S3 bucket candidates
    s3_names = [
        target, f"{target}-backup", f"{target}-assets",
        f"{target}-static", f"{target}-media", f"{target}-uploads",
        f"{target}-dev", f"{target}-staging", f"{target}-prod",
        f"{target.replace('.', '-')}",
    ]

    print("\n[*] Checking S3 buckets...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(check_s3, name): name for name in s3_names}
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            found, preview = future.result()
            if found:
                print(f"  [+] LISTABLE: {name}.s3.amazonaws.com")
                print(f"      {preview[:100]}")

    # Firebase
    print("\n[*] Checking Firebase RTDB...")
    fb_names = [target.replace(".", "-"), target.split(".")[0]]
    for name in fb_names:
        found, preview = check_firebase(name)
        if found:
            print(f"  [+] OPEN: {name}.firebaseio.com")
            print(f"      {preview[:100]}")

    # GitHub org
    print("\n[*] Checking GitHub org...")
    found, repos = check_github(target)
    if found:
        print(f"  [+] GitHub org: {target}")
        for r in repos:
            print(f"      {r}")

    print(f"\n[*] Done.")

if __name__ == "__main__":
    main()