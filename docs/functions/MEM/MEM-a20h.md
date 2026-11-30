# proof_cyclic_scan_matches_two_segment

Function ID: MEM-a20h (domain MEM)

## Tier 1: Beginner

A Kani harness that proves the cyclic first-free scan always returns exactly what the old two-segment search returned, over every symbolic two-word bitmap, hint, and limit.

## Tier 2: Silicon Reality

Bounded model check over symbolic u64 words, symbolic from < limit <= 128 (two bitmap words), comparing find_zero_cyclic against the composition find_zero(from, limit) or-else find_zero(0, from); unwind 16 covers the at-most-two-iteration word loops. The equivalence pins the CEP-11 repair to the exact observable contract of the composition it replaced; evidence class E2 within the declared bound, single-word-bitmap gaps covered by the adversarial unit matrix.

## Silent Failure Checklist

1. Fallbacks: none; the reference is the specified composition, not a fallback path.
2. Truncation: none; from and limit are constrained to the two-word window where both scans are total.
3. Wrapping: harness preconditions keep from < limit so segments stay disjoint, mirroring the implementation contract.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
