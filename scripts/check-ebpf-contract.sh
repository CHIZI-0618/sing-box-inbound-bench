#!/usr/bin/env bash
set -euo pipefail

producer=$(cd "${1:?supply the sing-box ebpf-inbound checkout}" && pwd)
fixtures=$(cd "$(dirname "$0")/../internal/subject/singbox/testdata" && pwd)
export CONTRACT_OUTPUT
CONTRACT_OUTPUT=$(mktemp -d)
trap 'rm -rf "$CONTRACT_OUTPUT"' EXIT
python3 - "$producer" "$fixtures" > "$CONTRACT_OUTPUT/overlay.json" <<'PY'
import json, sys
json.dump({"Replace": {sys.argv[1]+"/daemon/benchmark_contract_test.go":
                       sys.argv[2]+"/producer_test.go"}}, sys.stdout)
PY
(cd "$producer" && GOWORK=off go test -mod=readonly -count=1 -overlay="$CONTRACT_OUTPUT/overlay.json" -run '^TestBenchmarkContract$' ./daemon)
for source in tc cgroup; do
  if [[ ${2:-} == --update ]]; then
    cp "$CONTRACT_OUTPUT/$source.json" "$fixtures/$source.json"
  else
    diff -u "$fixtures/$source.json" "$CONTRACT_OUTPUT/$source.json"
  fi
done
