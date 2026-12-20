# Contributing

Thanks for helping. This repo only accepts **low false-positive** templates, and the test suite enforces that.

## Requirements for every template

1. **Strong evidence:** two independent conditions joined with `matchers-condition: and`, a random per-scan marker, a file signature (magic bytes), or out-of-band proof through interactsh.
2. **Negative matchers** for soft-404, SPA catch-all and WAF pages wherever they apply.
3. **Variables in matchers go in `word` or `dsl` matchers, never in `regex`.** Nuclei does not evaluate `{{var}}` inside regex.
4. **No destructive behavior:** no writes (PUT/DELETE), uploads, brute force, DoS or default-credential spraying, and no third-party payload hosts.
5. **Tests in both directions:** add a vulnerable route and a trap route to `tests/mock_server.py`. CI must show `PASS` (hit on vuln, silent on clean).
6. **Naming:** `A0X-<short-name>.yaml`, with an ID that starts with `owasp-a0x-`.
7. **Description:** say *what* the template detects, *why* it avoids false positives, and *how* to confirm a hit.
8. **No copied templates from unlicensed repos.** Write the check yourself and credit the idea.

## Workflow

```bash
nuclei -validate -t web/your-template.yaml
bash tests/run_tests.sh   # must print N/N templates passed
```
