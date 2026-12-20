#!/usr/bin/env python3
"""Compare nuclei results: every template id must appear for vuln and never for clean."""
import glob
import json
import sys

import yaml

ids = sorted(yaml.safe_load(open(f))["id"] for f in glob.glob("web/*.yaml"))


def hits(mode):
    found = {}
    try:
        for line in open(f"tests/out/{mode}.jsonl"):
            line = line.strip()
            if line:
                r = json.loads(line)
                found.setdefault(r["template-id"], set()).add(r.get("matcher-name") or "-")
    except FileNotFoundError:
        pass
    return found


vuln, clean = hits("vuln"), hits("clean")
fail = 0
print(f"{'template':45} {'vuln':6} {'clean':6} result")
for i in ids:
    tp, fp = i in vuln, i in clean
    ok = tp and not fp
    fail += not ok
    note = "" if ok else ("FALSE POSITIVE " + ",".join(sorted(clean[i])) if fp else "MISSED")
    print(f"{i:45} {'hit' if tp else '-':6} {'hit' if fp else '-':6} {'PASS' if ok else 'FAIL ' + note}")
print(f"\n{len(ids) - fail}/{len(ids)} templates passed")
open("tests/out/failed.txt", "w").write("\n".join(i for i in ids if not (i in vuln and i not in clean)))
sys.exit(1 if fail else 0)
