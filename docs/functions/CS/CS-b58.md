# proof_estimate_core_classification

Function ID: CS-b58 (domain CS)

## Tier 1: Beginner

Kani harness for the estimator core (ticket CEP-108): over every symbolic (c_max, sample_count) pair in the bounded space (c <= 8, N <= 9), the core classifies exactly — each refusal arm fires exactly when its predicate holds — and any returned claim is at most the independent plain floor of -log2(c/N) (recomputed in the harness by checked shifts, never from the estimator's arithmetic), the constant window (c = n) clamps to zero bits, and the core is deterministic. The conservative-low direction is the security property: the fixed-point rounding can never inflate the claim above the uncorrected estimate.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source (bounded count space declared in the registry; the host matrices CS-c122/CS-c123 cover the full domain through 4096); unwind 64; proof-time only. VERIFIED on the recorded 2026-12-04 cargo kani run (81 s, kani 0.68.0/CBMC 6.11.0, log in verification/evidence/kani/). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the classification is asserted exact per arm.
2. Truncation: none; the claim is compared against the independently computed plain floor.
3. Wrapping: the reference uses checked shifts; the estimator's own checked arms are the defense.
4. Error codes: InvalidArgument, WindowTooSmall, InvalidEntropyClaim asserted on their exact arms; any other class panics the harness.
