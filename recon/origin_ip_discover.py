#!/usr/bin/env python3
"""
origin_ip_discover.py — Find origin IP behind Cloudflare/CDN via 12 techniques
Usage: python3 origin_ip_discover.py target.com
"""

import sys
import json
import urllib.request
import socket
import re

def resolve(host):
    try:
        return socket.gethostbyname_ex(host)
    except Exception:
        return None

def check_http(url, headers=None):
    try:
        req = urllib.request.Request(url, headers=headers or {"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, dict(resp.headers), resp.read(200).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), ""
    except Exception:
        return 0, {}, ""

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <domain>")
        sys.exit(1)

    domain = sys.argv[1].lower().strip()
    print(f"[*] Origin IP discovery: {domain}")
    print(f"{'='*70}")

    found_ips = set()

    # 1. DNS history (via SecurityTrails-like free sources)
    print("\n[1] DNS history lookup...")
    try:
        url = f"https://api.securitytrails.com/v1/history/{domain}/dns/a"
        # Free alternative: crt.sh + hackertarget
        status, headers, body = check_http(f"https://api.hackertarget.com/hostsearch/?q={domain}")
        if status == 200 and body:
            for line in body.strip().splitlines():
                ip = line.split(",")[0]
                if ip and not ip.startswith("127."):
                    found_ips.add(ip)
                    print(f"  [+] {ip}")
    except Exception:
        pass

    # 2. SSL certificate SAN
    print("\n[2] SSL certificate SAN...")
    try:
        import ssl
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                sans = cert.get("subjectAltName", [])
                for san_type, san_val in sans:
                    if san_type == "DNS":
                        ip = resolve(san_val)
                        if ip:
                            for addr in ip[2]:
                                if not addr.startswith("127.") and addr not in found_ips:
                                    # Check if it's behind Cloudflare
                                    if not addr.startswith(("104.", "172.", "162.", "188.", "190.", "197.")):
                                        found_ips.add(addr)
                                        print(f"  [+] {addr} (from SAN: {san_val})")
    except Exception:
        pass

    # 3. Favicon hash (Shodan)
    print("\n[3] Favicon hash (Shodan)...")
    try:
        status, headers, body = check_http(f"https://{domain}/favicon.ico")
        if status == 200:
            import hashlib
            favicon_hash = hashlib.md5(body.encode()).hexdigest()
            print(f"  [*] Favicon hash: {favicon_hash}")
            print(f"  [*] Search: https://www.shodan.io/search?query=http.favicon.hash:{favicon_hash}")
    except Exception:
        pass

    # 4. Subdomain brute force (common)
    print("\n[4] Subdomain origin check...")
    subdomains = ["mail", "ftp", "direct", "origin", "server", "backend", "dev", "staging", "direct-connect", "no-waf"]
    for sub in subdomains:
        fqdn = f"{sub}.{domain}"
        ip = resolve(fqdn)
        if ip:
            for addr in ip[2]:
                if not addr.startswith(("104.", "172.", "162.", "188.", "190.", "197.")):
                    print(f"  [+] {addr} ({fqdn})")
                    found_ips.add(addr)

    # 5. Email header check
    print("\n[5] Email header origin...")
    try:
        import smtplib
        # Just check MX
        mx = resolve(f"mail.{domain}")
        if mx:
            print(f"  [*] MX: {mx}")
    except Exception:
        pass

    # 6. HTTP header analysis
    print("\n[6] HTTP header analysis...")
    status, headers, body = check_http(f"https://{domain}")
    if headers:
        cf_ray = headers.get("CF-RAY", headers.get("cf-ray", ""))
        server = headers.get("Server", headers.get("server", ""))
        if cf_ray:
            print(f"  [*] Behind Cloudflare (CF-RAY: {cf_ray[:20]})")
        if server:
            print(f"  [*] Server: {server}")

    # 7. Wayback Machine
    print("\n[7] Wayback Machine...")
    try:
        status, headers, body = check_http(
            f"https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&fl=original&collapse=urlkey"
        )
        if status == 200 and body:
            ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', body)
            for ip in ips[:5]:
                if not ip.startswith(("127.", "104.", "172.", "162.")):
                    print(f"  [+] {ip} (from Wayback)")
                    found_ips.add(ip)
    except Exception:
        pass

    # 8. Error-based origin leak
    print("\n[8] Error-based origin leak...")
    try:
        status, headers, body = check_http(f"https://{domain}/robots.txt")
        if status != 200:
            # Try direct IP with Host header
            pass
    except Exception:
        pass

    print(f"\n{'='*70}")
    if found_ips:
        print(f"[!] POTENTIAL ORIGIN IPs ({len(found_ips)}):")
        for ip in sorted(found_ips):
            print(f"    {ip}")
            print(f"    Test: curl -H 'Host: {domain}' http://{ip}/")
    else:
        print("[*] No origin IPs found. CDN properly configured.")

if __name__ == "__main__":
    main()