# proof_on_tick_total_and_exact

Function ID: CS-b21 (domain CS)

## Tier 1: Beginner

A Kani harness proving the tick judge is exactly the specified rule for every possible pair of inputs and never crashes.

## Tier 2: Silicon Reality

Exhaustive over the complete input domain: every u8 level (256 values, including the out-of-range fail-closed arm) paired with every u16 consumed count (65536 values), covered symbolically without enumeration. The asserted property: the decision is Keep exactly when the level index is below PRIORITY_LEVELS and the consumed count is below QUANTUM; every other pair returns PreemptToNext. No loops, so the unwind 8 annotation is nominal. Result: VERIFIED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; 0 of 4 failed; log verification/evidence/kani/proof_on_tick_total_and_exact.log).

## Silent Failure Checklist

1. Fallbacks: none; the fail-closed arm is asserted, not silently taken.
2. Truncation: the u8 level is widened with usize::from before comparison; no narrowing conversions.
3. Wrapping: none; the function under proof performs comparisons only.
4. Error codes: none; the function under proof has no error channel by design (the decision type is the contract).
