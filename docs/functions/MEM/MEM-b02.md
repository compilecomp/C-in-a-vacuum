# proof_canonical_classification_total

Function ID: MEM-b02 (domain MEM)

## Tier 1: Beginner

Kani proof harness: canonical classification is total and exact. Every u64 is classified without panic, the answer matches an independent bit-by-bit reference (bits 48 through 63 all equal bit 47), and the decomposition is total, exact, and index-bounded for every u64.

## Tier 2: Silicon Reality

Symbolic execution over the full u64 address space; unwind bound 32 covers the harness's 16-iteration reference loop over bits 48..=63 plus the decomposition. The reference loop is deliberately independent of the implementation's shift-and-compare form, so an off-by-one in either the sign bit or the tail mask shows up as a mismatch. Registered in verification/proof-registry.json as MEM-b02; result VERIFIED (recorded central run 2026-12-01, kani 0.68.0/CBMC 6.11.0, 0 failed checks; log verification/evidence/kani/).

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact.
2. Truncation: the to_va equality against the masked input pins that no field is lost in decomposition.
3. Wrapping: full u64 space; index bounds asserted below 512 by construction.
4. Error codes: n/a; proof artifact (assertions, not error propagation).
