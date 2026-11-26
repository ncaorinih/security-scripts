# Methodology

## Target Triage Flow

```
New Target
    │
    ▼
┌─────────────────────────────────┐
│ 1. FINGERPRINT                  │
│    - Tech stack (Wappalyzer)    │
│    - CDN/WAF (header analysis)  │
│    - Framework (errors, paths)  │
└─────────────┬───────────────────┘
              │
              ▼
┌─────────────────────────────────┐
│ 2. RECON                        │
│    - Subdomains (subfinder+crt) │
│    - Wayback URLs               │
│    - JS endpoint extraction     │
│    - GitHub dorks               │
└─────────────┬───────────────────┘
              │
              ▼
┌─────────────────────────────────┐
│ 3. MAPPING                      │
│    - API surface (Swagger/Graph)│
│    - Auth flows                 │
│    - File upload points         │
│    - Admin panels               │
└─────────────┬───────────────────┘
              │
              ▼
┌─────────────────────────────────┐
│ 4. EXPLOITATION                 │
│    - IDOR/BOLA                  │
│    - Auth bypass                │
│    - Injection                  │
│    - SSRF                       │
└─────────────┬───────────────────┘
              │
              ▼
┌─────────────────────────────────┐
│ 5. VALIDATION                   │
│    - PoC script                 │
│    - Evidence capture           │
│    - Impact assessment          │
└─────────────────────────────────┘
```

## Bug Class Priority

| Priority | Class | Why |
|----------|-------|-----|
| P0 | RCE, Auth bypass | Direct system compromise |
| P1 | IDOR/BOLA, SQLi | Data access |
| P2 | SSRF, XSS | Pivot / session theft |
| P3 | Info disclosure, CORS | Recon value |
| P4 | Rate limit, headers | Hardening |

## Evidence Hygiene

- Redact PII from screenshots
- Use test accounts, never real user data
- Timestamp all evidence (UTC)
- Hash PoC files (sha256)
- One finding = one evidence chain