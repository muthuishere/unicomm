#!/bin/sh
# Runs every binding's conformance demo against a running PQ server (pq-mvp --demo-insecure in mvp/).
# Each prints PASS/FAIL/SKIP lines; exit code is non-zero if any language fails.
cd "$(dirname "$0")"
export UNICOMM_CA="${UNICOMM_CA:-$(cd .. && pwd)/certs/ca.pem}"
rc=0
run() { name=$1; shift; echo "== $name"; "$@" || { echo "FAIL $name exited non-zero"; rc=1; }; }
run go     sh -c 'cd go && CGO_ENABLED=0 go run ./cmd/demo'
run python sh -c 'cd python && python3 demo.py'
run ts     sh -c 'cd ts && node demo.ts'
run csharp sh -c 'cd csharp && dotnet run --project Demo -v q --nologo'
run java   sh -c 'cd java && java --enable-native-access=ALL-UNNAMED Demo.java'
exit $rc
