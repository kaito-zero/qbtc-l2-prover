#!/usr/bin/env bash
# Measure the proving cost of one Keccak-f[1600] permutation and one Poseidon2
# permutation, using the example binary that ships with Plonky3.
#
# These two numbers, multiplied by the operation counts from the cost model
# (cargo run --bin cost-model), give a proving cost per L2 transaction for each
# of the two signature options.
#
# Usage:
#   scripts/bench_primitives.sh [PLONKY3_DIR] [LOG_TRACE_LENGTH]
#
# Rows are appended to results/primitives.tsv and full logs are kept beside it.

set -euo pipefail

P3="${1:-plonky3}"
LOG_LEN="${2:-14}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT/results"
OUT="$OUT_DIR/primitives.tsv"
BIN="$P3/target/release/examples/prove_prime_field_31"

if [ ! -x "$BIN" ]; then
  echo "Build the example first:" >&2
  echo "  git clone https://github.com/Plonky3/Plonky3 $P3" >&2
  echo "  cd $P3 && RUSTFLAGS='-Ctarget-cpu=native' cargo build --release \\" >&2
  echo "      -p p3-examples --example prove_prime_field_31 --features parallel" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
if [ ! -s "$OUT" ]; then
  printf 'date\tfield\tobjective\tdft\tmerkle_hash\tlog_trace_len\tpermutations\tprove_s\tus_per_perm\tproven_bits\tconjectured_bits\n' > "$OUT"
fi

run () {           # field, objective, dft, merkle hash, log trace length
  local field="$1" obj="$2" dft="$3" mh="$4" len="$5"
  echo "== $field / $obj / dft=${dft:-default} / merkle=$mh / 2^$len rows"
  local log="$OUT_DIR/${field}_${obj}_${mh}_${len}.log"
  local args=(--field "$field" --objective "$obj" --merkle-hash "$mh"
              --log-trace-length "$len")
  [ -n "$dft" ] && args+=(--discrete-fourier-transform "$dft")

  if ! "$BIN" "${args[@]}" > "$log" 2>&1; then
    echo "   FAILED, see $log" >&2
    tail -n 3 "$log" >&2
    return 1
  fi

  python3 "$ROOT/scripts/parse_bench.py" "$log" "$field" "$obj" "${dft:-}" "$mh" "$len" >> "$OUT"
  tail -n 1 "$OUT" | awk -F'\t' '{printf "   %s permutations, prove %ss -> %s us/perm (%s proven / %s conjectured bits)\n", $7, $8, $9, $10, $11}'
}

# Mersenne31 uses the Circle STARK. Keccak-f is the primitive ML-DSA-65 needs
# (SHAKE); Poseidon2 is the primitive a hash-based L2 signature needs.
# The Poseidon2 AIR is vectorised 8 rows wide, so it is run 3 shorter to prove
# a comparable number of permutations.
run mersenne-31 keccak-f-permutations   ""                    poseidon-2 "$LOG_LEN"
run mersenne-31 poseidon-2-permutations ""                    poseidon-2 "$((LOG_LEN - 3))"

# Baby Bear for comparison: a 31-bit field with a plain radix-2 FFT instead of
# the circle group. It requires an explicit DFT choice.
run baby-bear   keccak-f-permutations   radix-2-dit-parallel  poseidon-2 "$LOG_LEN"
run baby-bear   poseidon-2-permutations radix-2-dit-parallel  poseidon-2 "$((LOG_LEN - 3))"

echo
echo "Results appended to $OUT"
cat "$OUT"
