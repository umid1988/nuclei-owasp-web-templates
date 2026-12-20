# 🧪 How the templates are tested

[← Back to main README](../README.md)

Validating syntax is not enough, because a template can be valid YAML and still never match, or match everything. In CI, every template therefore goes through a **true-positive / false-positive** test.

## Pieces

| File | Role |
|---|---|
| `mock_server.py` | A single Python HTTP server with two modes. `vuln` exposes every weakness the templates look for. `clean` serves the same routes hardened and adds false-positive traps. |
| `run_tests.sh` | Starts both modes (ports 8001 and 8002). It runs the normal templates against `/`, the bucket template against `/s3bucket`, and the DAST templates against parameterized URLs, and writes JSONL results. |
| `check.py` | Passes a template only if its ID is in the `vuln` results **and** absent from the `clean` results. Exits non-zero on any failure. |
| `debug_failed.sh` | Runs only when CI fails. It reruns each failing template against `vuln` with `-debug`, so the raw requests and responses appear in the log. |

## Run locally

```bash
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
pip install pyyaml
bash tests/run_tests.sh
```

Example output:

```
template                                      vuln   clean  result
owasp-a01-403-header-bypass                   hit    -      PASS
owasp-a05-crlf-injection                      hit    -      PASS
...
23/23 templates passed
```

## Lessons the test suite caught

These bugs passed `nuclei -validate` but failed the test, and are now fixed:

1. **Variables are not evaluated inside `regex` matchers.** `{{evil}}` inside a regex is never replaced with its value, so the CRLF and open-redirect templates could never match. The CORS template only matched through its `null` branch. These checks now use `word` matchers, which evaluate variables.
2. **`payloads` combined with `req-condition` runs requests in parallel**, so request triples from different payload values got mixed up. The Next.js template now sends its requests in a fixed order without payloads.
3. **Values inside `payloads` that reference variables are not evaluated** (`"https://{{evil}}/"`). Fuzz values are now listed directly under `fuzz:`.

## Adding a template

Add a route to **both** modes of `mock_server.py`: the vulnerable behavior, and a clean behavior that would fool a sloppy matcher. The test then proves both directions. See [CONTRIBUTING.md](../CONTRIBUTING.md).
