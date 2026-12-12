#!/usr/bin/env bash
# Build a copy of the Cairo circuit verifier that accepts Starknet L1 authorization proofs.
#
#   tools/starknet-l1-probe/setup.sh [insecure-test|standard]
#
# Fetches starkware-libs/proving at the revision Starknet L1 pins, copies its
# stwo_cairo_verifier workspace into .work/cairo-<format>, and applies the three changes the
# probe needs: the M31 channel (m31-channel.patch), the format's constants (gen_consts.py),
# and, for the insecure test format only, a lower security floor.
set -euo pipefail

FORMAT="${1:-insecure-test}"
PROVING_REV=3a396f51036e91f17d694a5523bc064782dd9ddf
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$HERE/.work"
CAIRO="$WORK/cairo-$FORMAT"

if [ -e "$CAIRO" ]; then
  echo "$CAIRO already exists; delete it to set up again" >&2
  exit 1
fi
mkdir -p "$WORK"
if [ ! -d "$WORK/proving/.git" ]; then
  git init -q "$WORK/proving"
  git -C "$WORK/proving" remote add origin https://github.com/starkware-libs/proving
fi
git -C "$WORK/proving" fetch -q --depth 1 origin "$PROVING_REV"
git -C "$WORK/proving" checkout -q FETCH_HEAD

cp -R "$WORK/proving/stwo_cairo_verifier" "$CAIRO"
patch -s -p1 -d "$CAIRO" < "$HERE/m31-channel.patch"
python3 "$HERE/gen_consts.py" "$FORMAT" "$CAIRO/crates/circuit_air/src"
if [ "$FORMAT" = "insecure-test" ]; then
  # 10 bits of grinding + 4 queries at blowup 2 = 14 bits; upstream's floor is 96.
  sed -i.bak 's/^const SECURITY_BITS: u32 = 96;/const SECURITY_BITS: u32 = 14;/' \
    "$CAIRO/crates/circuit_air/src/lib.cairo"
  rm "$CAIRO/crates/circuit_air/src/lib.cairo.bak"
  # The PCS verifier also refuses less than 20 bits of grinding.
  sed -i.bak 's/^pub const MIN_POW_BITS: u32 = 20;/pub const MIN_POW_BITS: u32 = 10;/' \
    "$CAIRO/crates/verifier_core/src/pcs/verifier.cairo"
  rm "$CAIRO/crates/verifier_core/src/pcs/verifier.cairo.bak"
  grep -q 'SECURITY_BITS: u32 = 14' "$CAIRO/crates/circuit_air/src/lib.cairo"
  grep -q 'MIN_POW_BITS: u32 = 10' "$CAIRO/crates/verifier_core/src/pcs/verifier.cairo"
fi
echo "verifier ready in $CAIRO; run tools/starknet-l1-probe/run.sh"
