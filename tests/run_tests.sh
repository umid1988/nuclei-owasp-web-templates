#!/usr/bin/env bash
# Runs every template against the vulnerable and the clean mock target.
# A template passes only if it fires on "vuln" AND stays silent on "clean".
set -u
cd "$(dirname "$0")/.."
mkdir -p tests/out
rm -f tests/out/*.jsonl

python3 tests/mock_server.py vuln 8001 &
python3 tests/mock_server.py clean 8002 &
sleep 2

COMMON="-duc -silent -jsonl -nc -rl 50 -timeout 10 -retries 1 -interactions-cooldown-period 15"

for mode in vuln clean; do
  port=8001; [ "$mode" = clean ] && port=8002
  base="http://127.0.0.1:$port"
  out="tests/out/$mode.jsonl"

  # 1) normal templates against the site root
  nuclei -t web/ -u "$base" $COMMON -o "$out.root"
  # 2) bucket template against the bucket URL
  nuclei -t web/A01-s3-bucket-listing.yaml -u "$base/s3bucket" $COMMON -o "$out.s3"
  # 3) DAST templates against parameterised URLs
  printf '%s\n' "$base/item?id=1" "$base/search?q=test" "$base/redirect?url=/home" "$base/fetch?url=/x" > "tests/out/$mode.urls"
  nuclei -dast -t web/ -l "tests/out/$mode.urls" $COMMON -o "$out.dast"

  cat "$out".* > "$out" 2>/dev/null || true
done

python3 tests/check.py
