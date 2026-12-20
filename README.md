<div align="center">

# 🌐 nuclei-owasp-web-templates

**Low false-positive [Nuclei](https://github.com/projectdiscovery/nuclei) templates for the OWASP Top 10:2025, each one proven in CI against a vulnerable target and a trap-filled clean target**

[![Validate and test templates](https://github.com/umid1988/nuclei-owasp-web-templates/actions/workflows/test.yml/badge.svg)](https://github.com/umid1988/nuclei-owasp-web-templates/actions/workflows/test.yml)
![Nuclei](https://img.shields.io/badge/nuclei-v3-blue)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010%3A2025-black)
![Templates](https://img.shields.io/badge/templates-23-orange)
![License](https://img.shields.io/badge/license-MIT-green)

[Template guide](web/README.md) · [How testing works](tests/README.md) · [Contributing](CONTRIBUTING.md) · Sister project: [nuclei-owasp-llm-templates](https://github.com/umid1988/nuclei-owasp-llm-templates)

</div>

---

## Why this exists

Public template collections are full of checks that match on a single keyword: `evil.com` anywhere in the body, the word `query` for GraphQL, `password=` for secrets. On real targets, especially SPAs that return `200 OK` for every path, those checks bury the few real bugs under noise.

This repo follows one rule: **a finding needs two independent pieces of evidence, a random marker that cannot match by coincidence, a file signature, or out-of-band proof.** CI enforces the rule. On every push, each template must:

1. ✅ **fire** against [`tests/mock_server.py vuln`](tests/mock_server.py), where every weakness is present, and
2. ❌ **stay silent** against `tests/mock_server.py clean`, a hardened target full of false-positive traps.

| Trap in the clean target | Templates it catches if they are sloppy |
|---|---|
| Catch-all SPA: `200 text/html` for **any** path | `.git`, `.env`, backups, logs, manifests, OpenAPI |
| Error pages that echo the input (`Invalid redirect target: https://…`, `URL not allowed: …`) | Open redirect, SSRF |
| URL-encoded reflection in `Location: /%0D%0AX-Zs-Crlf%3A…` | CRLF injection |
| GraphQL error that echoes the introspection query | GraphQL introspection |
| AWS documentation key `AKIAIOSFODNN7EXAMPLE`, `sk_live_...` placeholders | Hard-coded secrets |
| Static CORS allow-list with credentials | CORS |
| Patched IIS (same status for every tilde request) | IIS short names |
| Installed WordPress ("wp-config.php already exists") | WordPress installer |
| Middleware that keeps redirecting even with the bypass header | Next.js CVE-2025-29927 |

> ⚠️ **No scanner is 100% accurate.** Mock tests prove the logic of each template, not its behavior against every real server. Always confirm a finding by hand before reporting it.

## Coverage: 23 templates

| OWASP Top 10:2025 | Template | Method | Severity |
|---|---|---|---|
| **A01** Broken Access Control | `A01-access-control-header-bypass` | 403 → X-Original-URL / X-Rewrite-URL, compared with baseline | high |
| | `A01-nextjs-middleware-bypass` | CVE-2025-29927, redirect → 200 with Next.js fingerprint | critical |
| | `A01-open-redirect-dast` | Random host, `Location` header only | medium |
| | `A01-ssrf-oob-dast` | interactsh HTTP callback with unique path | high |
| | `A01-s3-bucket-listing` | `ListBucketResult` + object entries | medium |
| **A02** Security Misconfiguration | `A02-cors-misconfig` | Random origin reflected + credentials | high |
| | `A02-sensitive-file-exposure` | `.git/config`, `.env` with content markers | high |
| | `A02-backup-archive-exposure` | **Magic bytes** (ZIP, GZIP, 7z, RAR, BZIP2, SQL dump) | high |
| | `A02-graphql-introspection` | Real `"queryType":{"name":…}` JSON | low |
| | `A02-openapi-exposure` | Spec version + `paths` object, not HTML | info |
| | `A02-iis-shortname` | Tilde wildcard vs random prefix status difference | low |
| | `A02-wordpress-setup-exposed` | Installer DB form fields + next-step link | critical |
| | `A02-host-header-injection` | Random X-Forwarded-Host inside an absolute URL, absent in baseline | medium |
| **A03** Supply Chain Failures | `A03-supply-chain-manifest` | Manifest JSON keys, not HTML | low |
| **A04** Cryptographic Failures | `A04-crypto-transport` | Missing HSTS, session cookie without Secure/HttpOnly | info |
| **A05** Injection | `A05-sqli-error-dast` | 40+ DB-specific error strings | high |
| | `A05-xss-reflected-dast` | Random unencoded tag in `text/html` | medium |
| | `A05-crlf-injection` | Random value parsed as a **real** response header | medium |
| **A06** Insecure Design | — | Manual only, see the [guide](web/README.md#a06--insecure-design-manual-only) | — |
| **A07** Authentication Failures | `A07-password-over-http` | Password form over HTTP, no redirect, no HSTS | medium |
| | `A07-hardcoded-secrets` | Strict vendor key formats, doc keys removed | high |
| **A08** Integrity Failures | `A08-missing-sri` | CDN script, no `integrity=` | info |
| **A09** Logging & Alerting | `A09-exposed-logs` | Real log-line format | medium |
| **A10** Exceptional Conditions | `A10-exception-stacktrace` | Framework-specific traces on malformed input | low |

## Quick start

```bash
git clone https://github.com/umid1988/nuclei-owasp-web-templates
cd nuclei-owasp-web-templates

# Validate
nuclei -validate -t web/

# Normal templates
nuclei -t web/ -u https://target.example

# DAST templates (SQLi, XSS, open redirect, SSRF) need URLs that have parameters
katana -u https://target.example -d 3 -f qurl -o urls.txt
nuclei -dast -t web/ -l urls.txt

# Secrets in JavaScript bundles
katana -u https://target.example -em js -o js.txt
nuclei -t web/A07-hardcoded-secrets.yaml -l js.txt

# Cloud bucket
nuclei -t web/A01-s3-bucket-listing.yaml -u https://bucket.s3.amazonaws.com

# Run the same TP/FP test suite locally
pip install pyyaml && bash tests/run_tests.sh
```

### Variables

| Variable | Default | Template |
|---|---|---|
| `protected` | `/admin` (A01 header bypass), `/dashboard` (Next.js) | A01 |
| `login` | `/login` | A07 password over HTTP |

## Safety by design

- ✅ Read-only. No PUT, no DELETE, no file uploads, no state changes.
- ✅ No brute force, no default credentials, no DoS. The largest template sends 40 requests.
- ✅ SSRF is proven only through your own interactsh host. No internal services, `file://` URLs or cloud metadata endpoints are probed.
- ✅ No third-party payload hosts (some public templates load configs from strangers' domains).
- ❌ Scan only systems you are authorized to test, and follow each program's rules on automated scanning.

## Credits

Several templates were **inspired by ideas** in [coffinxp/nuclei-templates](https://github.com/coffinxp/nuclei-templates): CRLF encodings, open redirect, backup files, IIS short names, X-Forwarded reflection and the SQL error list. That repository has no license, so no file was copied. Every template here was written from scratch in the low-FP style and is verified by the test suite. The Next.js check builds on the CVE-2025-29927 research by zhero and Assetnote.

## Author

**Zerosec (Umid Norbekov)** is an offensive security researcher and bug bounty hunter who focuses on web and AI/LLM security (HackAI).
GitHub: [@umid1988](https://github.com/umid1988)

## License

[MIT](LICENSE). Use these templates responsibly and only with permission.
