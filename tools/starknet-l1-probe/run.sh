#!/usr/bin/env bash
# Run the patched Cairo circuit verifier on a Starknet L1 proof in the Cairo input layout.
#
#   tools/starknet-l1-probe/run.sh [format] [arguments file]
#
# Needs Scarb 2.18.0 on PATH (upstream's pin) and a setup.sh run for the format. Prints the
# verifier's output hash and its resource usage. A proof the verifier rejects makes the run
# panic.
set -euo pipefail

FORMAT="${1:-insecure-test}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ARGS="${2:-$HERE/fixtures/insecure_test_two_signatures.felts.json}"
ARGS="$(cd "$(dirname "$ARGS")" && pwd)/$(basename "$ARGS")"

cd "$HERE/.work/cairo-$FORMAT"
scarb --profile proving execute \
  --package stwo_circuit_verifier \
  --features qm31_opcode \
  --arguments-file "$ARGS" \
  --print-resource-usage \
  --print-program-output
