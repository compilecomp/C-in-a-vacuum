# proof_fused_run_matches_reference

Function ID: MEM-a21h (domain MEM)

## Tier 1: Beginner

A Kani harness that proves the fused run search returns the same lowest origin as a naive first-fit reference, over every symbolic single-word bitmap, window, and run length.

## Tier 2: Silicon Reality

Bounded model check over a symbolic u64 word, symbolic from <= limit <= 64 and run_len in 1..=64: the fused find_zero_run is compared against a naive scan that walks every origin and verifies it with the independent run_is_zero verifier; unwind 72 covers the worst alternating-bit in-word restart pattern and the naive reference loop. The equivalence pins the CEP-12 repair to the lowest-origin contract; evidence class E2 within the declared bound, multi-word windows covered by the adversarial unit matrix.

## Silent Failure Checklist

1. Fallbacks: none; the naive reference is an independent computation, not a fallback of the implementation.
2. Truncation: none; all four parameters are constrained inside the single-word window.
3. Wrapping: origin + run_len in the reference is guarded by the loop condition; the implementation's clamped counters are the property under test.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
