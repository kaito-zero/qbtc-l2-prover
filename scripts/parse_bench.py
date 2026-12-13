#!/usr/bin/env python3
"""Turn one prove_prime_field_31 log into a TSV row.

Usage: parse_bench.py LOG FIELD OBJECTIVE DFT MERKLE_HASH LOG_TRACE_LEN
"""

import re
import sys
from datetime import date, timezone, datetime

ANSI = re.compile(r"\x1b\[[0-9;]*m")


def permutations(text: str) -> int:
    """How many permutations the run proved.

    The binary prints either "Proving 682 Keccak-F permutations" or
    "Proving 2^14 native Poseidon2 permutations".
    """
    m = re.search(r"Proving 2\^(\d+)", text)
    if m:
        return 1 << int(m.group(1))
    m = re.search(r"Proving (\d+)", text)
    if m:
        return int(m.group(1))
    raise SystemExit("no permutation count in the log")


def prove_seconds(text: str) -> float:
    """Wall time of the `prove` span, excluding trace generation and verify."""
    m = re.search(r"INFO\s+prove \[ ([0-9.]+)(ms|s|µs|us) ", text)
    if not m:
        raise SystemExit("no prove span in the log")
    value, unit = float(m.group(1)), m.group(2)
    return value * {"s": 1.0, "ms": 1e-3, "us": 1e-6, "µs": 1e-6}[unit]


def security(text: str) -> tuple[str, str]:
    proven = re.search(r"Proven security: (\d+) bits", text)
    conj = re.search(r"Conjectured security: (\d+) bits", text)
    return (proven.group(1) if proven else "?", conj.group(1) if conj else "?")


def main() -> None:
    log, field, objective, dft, merkle_hash, log_len = sys.argv[1:7]
    text = ANSI.sub("", open(log, encoding="utf-8", errors="replace").read())

    if "Proof Verified Successfully" not in text:
        raise SystemExit(f"{log}: the proof did not verify, refusing to record it")

    perms = permutations(text)
    secs = prove_seconds(text)
    proven, conj = security(text)

    today = datetime.now(timezone.utc).date().isoformat()
    print(
        "\t".join(
            [
                today,
                field,
                objective,
                dft or "default",
                merkle_hash,
                log_len,
                str(perms),
                f"{secs:.3f}",
                f"{secs * 1e6 / perms:.1f}",
                proven,
                conj,
            ]
        )
    )


if __name__ == "__main__":
    main()
