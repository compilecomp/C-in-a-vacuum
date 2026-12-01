# proof_storm_verdict_total

Function ID: CS-b35 (domain CS)

## Tier 1: Beginner

Kani harness proving the storm verdict is total (no panic for any window state) and equals exactly the threshold comparison, before and after bounded advance/record sequences.

## Tier 2: Silicon Reality

Bounded model check: the window counter is seeded with a symbolic u64 through the declared cfg(kani) state witness (a bounded raise sequence cannot cover the u64 space), then three symbolic advance-or-record steps run against a shadow specification with saturating adds; unwind 16. Pins the equality of the verdict with the pure comparison at every step, which is the totality argument for the mitigation trigger. VERIFIED (recorded cargo kani run 2026-12-01, 2 vCPU/4 GiB: 89 checks, 0 failed).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the state witness is declared and compiled only under cfg(kani).
3. Wrapping: covered: the shadow uses saturating adds exactly as the line does.
4. Error codes: none on the modeled paths; a panic or verdict mismatch aborts cargo kani with a counterexample.
