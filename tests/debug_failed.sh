#!/usr/bin/env bash
# Re-runs failing templates against the vulnerable mock with -debug, to see raw traffic.
cd "$(dirname "$0")/.."
python3 tests/mock_server.py vuln 8001 & sleep 2
for id in $(cat tests/out/failed.txt 2>/dev/null); do
  f=$(grep -l "^id: $id$" web/*.yaml)
  echo "################ $id ($f)"
  if grep -q "fuzzing:" "$f"; then
    printf '%s\n' "http://127.0.0.1:8001/redirect?url=/home" "http://127.0.0.1:8001/item?id=1" > /tmp/u.txt
    timeout 120 nuclei -duc -dast -t "$f" -l /tmp/u.txt -debug -nc 2>&1 | head -120
  else
    timeout 120 nuclei -duc -t "$f" -u http://127.0.0.1:8001 -debug -nc 2>&1 | head -160
  fi
done
