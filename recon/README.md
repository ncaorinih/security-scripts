# Recon Scripts

## Passive Subdomain Enum

```bash
#!/bin/bash
# passive-recon.sh — Passive subdomain + asset discovery
# Usage: ./passive-recon.sh target.com

TARGET=$1
[ -z "$TARGET" ] && echo "Usage: $0 <domain>" && exit 1

echo "[*] Subfinder..."
subfinder -d "$TARGET" -silent 2>/dev/null

echo "[*] Certificate transparency..."
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" | jq -r '.[].name_value' 2>/dev/null | sort -u

echo "[*] Wayback..."
curl -s "https://web.archive.org/cdx/search/cdx?url=*.$TARGET/*&output=text&fl=original&collapse=urlkey" 2>/dev/null | sort -u

echo "[*] DNS bruteforce (common prefixes)..."
for sub in www api admin dev staging test portal app mail vpn cdn static assets; do
  host "$sub.$TARGET" 2>/dev/null | grep -q "has address" && echo "$sub.$TARGET"
done
```

## JS Endpoint Extraction

```bash
#!/bin/bash
# extract-endpoints.sh — Pull API endpoints from JavaScript files
# Usage: ./extract-endpoints.sh https://target.com/app.js

URL=$1
curl -s "$URL" | grep -oP '(?:fetch|axios|XMLHttpRequest|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*["\x27]([^"\x27]+)["\x27]' | cut -d'"' -f2 | sort -u
```

## Certificate Transparency (crt.sh fallback)

```bash
#!/bin/bash
# crtsh-fallback.sh — crt.sh with fallback chain
# Usage: ./crtsh-fallback.sh target.com

TARGET=$1

# Try crt.sh
RESULT=$(curl -s "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null)
if [ -n "$RESULT" ]; then
  echo "$RESULT" | jq -r '.[].name_value' | sort -u
  exit 0
fi

# Fallback: Subfinder
echo "[!] crt.sh failed, trying subfinder..."
subfinder -d "$TARGET" -silent 2>/dev/null

# Fallback: OTX
echo "[!] Trying AlienVault OTX..."
curl -s "https://otx.alienvault.com/api/v1/indicators/domain/$TARGET/passive_dns" | jq -r '.passive_dns[].hostname' 2>/dev/null | sort -u
```