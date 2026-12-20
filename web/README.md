# 📖 Template guide: OWASP Top 10:2025

[← Back to main README](../README.md)

For each template: **what** it checks, **why** it avoids false positives, and **what to do** after a hit.

---

## A01 · Broken Access Control

### `A01-access-control-header-bypass.yaml`
- **Checks:** a path that returns 403/401 (default `/admin`) becomes reachable through `X-Original-URL` or `X-Rewrite-URL`.
- **False-positive guard:** 4 requests are compared with `req-condition`, and the bypass response must differ from the homepage baseline.
- **Next:** confirm admin-only content by hand. For IDOR, test with two accounts in Burp Autorize.
- `-var protected=/admin/users`

### `A01-nextjs-middleware-bypass.yaml`: CVE-2025-29927
- **Checks:** a path protected by middleware (redirect or deny) returns 200 when it carries `X-Middleware-Subrequest` in the Next.js 15 or `src/` format.
- **False-positive guard:** the path must be protected first, and Next.js evidence is required (an `x-middleware*` or `x-nextjs*` header, or `/_next/` assets). Requests run in a fixed order.
- **Next:** show which protected content became reachable. Fixed in 12.3.5, 13.5.9, 14.2.25 and 15.2.3.
- `-var protected=/dashboard`. The template also tries `/admin` and `/account`.

### `A01-open-redirect-dast.yaml`
- **Checks:** each query value is replaced with `https://`, `//`, `/\` and `https:` URLs pointing to a random host.
- **False-positive guard:** only a 3xx response whose `Location` header starts with the random host matches. A URL printed in the body never matches.
- **Next:** show impact. Chain it with OAuth `redirect_uri` for token theft, or with SSRF filters that follow redirects.

### `A01-ssrf-oob-dast.yaml`
- **Checks:** each query value is replaced with a unique interactsh URL. OWASP 2025 places SSRF under A01.
- **False-positive guard:** the match is an HTTP callback carrying the unique path `/zs-ssrf`. Reflection in the response cannot produce it.
- **Next:** the extractor shows the fetching User-Agent. Test internal reachability by hand, and only in scope.

### `A01-s3-bucket-listing.yaml`
- **Checks:** an anonymous object listing on S3-compatible storage.
- **False-positive guard:** `ListBucketResult`, `<Contents>` and `<Key>` must all appear. AccessDenied and NoSuchBucket responses do not match.
- Run it against the bucket URL.

---

## A02 · Security Misconfiguration

| Template | Evidence required | After a hit |
|---|---|---|
| `A02-cors-misconfig` | `Access-Control-Allow-Origin` equals the random origin (or `null`) **and** `Allow-Credentials: true` | Scan an authenticated endpoint and show user data read cross-origin |
| `A02-sensitive-file-exposure` | `.git/config`: `[core]` + `repositoryformatversion`. `.env`: a real `KEY=` line. Not HTML | Report the file; use git-dumper only if the program allows it |
| `A02-backup-archive-exposure` | The body **starts with** a ZIP, GZIP, 7z, RAR or BZIP2 signature, or with an SQL dump header | List the archive contents; do not download large files |
| `A02-graphql-introspection` | JSON `"queryType":{"name":"…"}`, which an echoed query cannot produce | Load the schema into GraphQL Voyager and test the mutations for authorization |
| `A02-openapi-exposure` | `"openapi"`/`"swagger"` version + `"paths"` object, not HTML | Use the spec as a map for access-control testing |
| `A02-iis-shortname` | IIS header + a status difference between `/*~1*/` and `/<random>*~1*/` | Enumerate with shortscan |
| `A02-wordpress-setup-exposed` | Installer fields `dbname` + `prefix` + link to `step=2` | **Do not** finish the installation; report it as critical |
| `A02-host-header-injection` | The random `X-Forwarded-Host` appears inside an absolute URL (`//host`) and is absent from the baseline | Test cache poisoning (add a cache buster) and password-reset links |

---

## A03 · Software Supply Chain Failures: `A03-supply-chain-manifest.yaml`
An exposed `package.json`, lockfile, `composer.*` or `yarn.lock`. The real finding is a vulnerable version, which you can confirm with osv.dev, `npm audit` or `composer audit`.

## A04 · Cryptographic Failures: `A04-crypto-transport.yaml`
Three named matchers: `missing-hsts`, `session-cookie-no-secure` and `session-cookie-no-httponly`. All are info severity and mainly useful in chains.

---

## A05 · Injection

DAST templates need URLs with parameters: `katana -f qurl | nuclei -dast -t web/`.

### `A05-sqli-error-dast.yaml`
- **Payloads:** `'`, `"`, `')`
- **Matcher:** more than 40 error strings from MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite, Access, DB2, Firebird and Sybase, plus JDBC, PDO, ODBC and Hibernate errors. A generic "error" never matches.
- **Confirm:** if `''` makes the error disappear, the parameter is injectable. Follow up with sqlmap within the program rules.

### `A05-xss-reflected-dast.yaml`
- **Payload:** `"><zsx<random>>`. It must come back unencoded in a `text/html` response.
- **Confirm:** run a real payload in a browser and check the CSP.

### `A05-crlf-injection.yaml`
- **Payloads:** CRLF, LF only, double-encoded, and UTF-8 `嘊嘍` (Node.js), placed in the path and in a query value.
- **False-positive guard:** the payload is `X-Zs-Crlf:<random>` without a space. `X-Zs-Crlf: <random>`, with a space, exists only after the HTTP client parsed it as a real header line. URL-encoded reflection inside `Location` therefore never matches.
- **Impact:** Set-Cookie injection, cache poisoning, or XSS through response splitting.

---

## A06 · Insecure Design (manual only)
Business-logic flaws cannot be scanned. Test these by hand:
- **Race conditions:** Burp Repeater's single-packet attack on coupons, transfers and OTP checks.
- **Workflow skipping:** jump straight to the final step of a flow.
- **Missing limits:** unlimited invites, resets or trials.

## A07 · Authentication Failures
- `A07-password-over-http`: a password form served over `http://` with no redirect and no HSTS.
- `A07-hardcoded-secrets`: strict key formats (AWS, Stripe live, GitHub, Slack, SendGrid, Google, private keys, OpenAI/Anthropic). The AWS documentation key is removed before matching. Run it on JS bundles: `katana -em js`. Google `AIza` keys are often public by design, so check their restrictions. **Never use a key you find.**

## A08 · Integrity Failures: `A08-missing-sri.yaml`
A script from a public CDN with no `integrity=` attribute on the page (compare the polyfill.io incident of 2024).

## A09 · Logging & Alerting: `A09-exposed-logs.yaml`
Readable Laravel, WordPress, Rails and generic logs. Real log-line formats are required.

## A10 · Mishandling of Exceptional Conditions: `A10-exception-stacktrace.yaml`
Malformed JSON, array or null-byte parameters, and an invalid UTF-8 path, followed by framework-specific traces. An exposed **Werkzeug debugger** or **Laravel Ignition** page can lead to RCE, so raise the severity once it is confirmed.
