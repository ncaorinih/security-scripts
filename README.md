# Security Scripts — NCAORI

> Security research tooling, recon scripts, exploitation references, and methodology notes.
> Built from active bug bounty and red team operations.

## Structure

```
security-scripts/
├── recon/          # Subdomain enum, OSINT, asset discovery
├── web-exploit/    # XSS, SSRF, SQLi, RCE, file upload, auth bypass
├── api/            # API recon, JWT abuse, GraphQL, BOLA/IDOR
├── reverse/        # APK reversing, binary analysis, anti-cheat
├── redteam/        # C2, phishing, AD attacks, shellcode
├── forensics/      # Memory, pcap, disk, stego
└── methodology/    # Workflows, checklists, target triage
```

## Quick Reference

### Recon One-Liners

```bash
# Subdomain enum (passive)
subfinder -d target.com -silent | httpx -silent -title -tech-detect

# Certificate transparency
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u

# Wayback URLs
curl -s "https://web.archive.org/cdx/search/cdx?url=*.target.com/*&output=text&fl=original&collapse=urlkey" | sort -u

# JS endpoint extraction
cat app.js | grep -oP '(?:fetch|axios|XMLHttpRequest|\.get|\.post|\.put|\.delete)\s*\(\s*["\x27]([^"\x27]+)["\x27]' | cut -d'"' -f2 | sort -u

# WAF detection
curl -s -o /dev/null -w "%{http_code}" https://target.com/?test=<script>alert(1)</script>
```

### API Probing

```bash
# Swagger/OpenAPI discovery
for path in /swagger.json /openapi.json /api-docs /v1/swagger.json /swagger-ui.html; do
  curl -s -o /dev/null -w "%{http_code} $path\n" "https://target.com$path"
done

# GraphQL introspection
curl -s -X POST https://target.com/graphql \
  -H "Content-Type: application/json" \
  -d '{"query":"{__schema{types{name fields{name}}}}"}'

# JWT analysis
echo "eyJ..." | cut -d. -f1 | base64 -d 2>/dev/null | jq .
echo "eyJ..." | cut -d. -f2 | base64 -d 2>/dev/null | jq .
```

### Cloud / Misconfig

```bash
# S3 bucket enum
for region in us-east-1 us-west-2 eu-west-1 ap-southeast-1; do
  curl -s "https://bucket.s3.$region.amazonaws.com/?list-type=2" | head -5
done

# Firebase RTDB
curl -s "https://project.firebaseio.com/.json" | head -c 500

# GitHub dorks
site:github.com "target.com" password
site:github.com "target.com" api_key
site:github.com "target.com" secret
```

## Usage

Each directory contains scripts and references for its category. Scripts are self-contained — copy, modify, run.

## Disclaimer

For authorized security testing and research only. All techniques documented here are part of active research workflows.