#!/usr/bin/env python3
"""
subdomain_enum.py — Passive + active subdomain enumeration
Usage: python3 subdomain_enum.py target.com
Output: unique subdomains, one per line
"""

import sys
import json
import subprocess
import urllib.request
import urllib.error
import concurrent.futures

def from_subfinder(domain):
    try:
        r = subprocess.run(["subfinder", "-d", domain, "-silent"],
                         capture_output=True, text=True, timeout=30)
        return set(r.stdout.strip().splitlines()) if r.stdout else set()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return set()

def from_crtsh(domain):
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            return {entry["name_value"] for entry in data}
    except Exception:
        return set()

def from_otx(domain):
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            return {entry["hostname"] for entry in data.get("passive_dns", [])}
    except Exception:
        return set()

def from_wayback(domain):
    try:
        url = f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=text&fl=original&collapse=urlkey"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            lines = resp.read().decode().strip().splitlines()
            subdomains = set()
            for line in lines:
                if line.startswith("http"):
                    host = line.split("/")[2]
                    if host.endswith(domain):
                        subdomains.add(host)
            return subdomains
    except Exception:
        return set()

def active_resolve(subdomains):
    """Resolve which subdomains are live."""
    live = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
        futures = {executor.submit(_resolve, s): s for s in subdomains}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                live.add(result)
    return live

def _resolve(subdomain):
    try:
        r = subprocess.run(["dig", "+short", subdomain],
                         capture_output=True, text=True, timeout=5)
        if r.stdout.strip():
            return subdomain
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass
    return None

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <domain>")
        sys.exit(1)

    domain = sys.argv[1].lower().strip()
    print(f"[*] Enumerating subdomains for {domain}...", file=sys.stderr)

    all_subs = set()
    sources = [
        ("subfinder", from_subfinder),
        ("crt.sh", from_crtsh),
        ("OTX", from_otx),
        ("Wayback", from_wayback),
    ]

    for name, func in sources:
        result = func(domain)
        if result:
            print(f"[+] {name}: {len(result)} subdomains", file=sys.stderr)
            all_subs |= result
        else:
            print(f"[-] {name}: no results", file=sys.stderr)

    print(f"[*] Total unique: {len(all_subs)}", file=sys.stderr)
    print("[*] Resolving live subdomains...", file=sys.stderr)

    live = active_resolve(all_subs)
    print(f"[+] Live: {len(live)}", file=sys.stderr)

    for sub in sorted(live):
        print(sub)

if __name__ == "__main__":
    main()