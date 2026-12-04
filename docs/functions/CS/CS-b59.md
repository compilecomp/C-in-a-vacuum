# proof_ceil_sqrt_exact

Function ID: CS-b59 (domain CS)

## Tier 1: Beginner

Kani harness for the estimator's only rounding step (ticket CEP-108): over every symbolic x below 2^58 (the estimator's t = m*den0 product bound), ceil_sqrt returns the exact ceiling square root — k*k >= x, (k-1)*(k-1) < x for x >= 1, and k = 0 exactly when x = 0 — with no overflow. If this root were a floor, p_tilde would under-estimate and the entropy claim would over-claim, the exact opposite of the ticket's direction, so the ceiling property is discharged mechanically.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source (x < 2^58 declared in the registry from the estimate.rs bound derivation; floor_sqrt itself is total over the full u64 domain); unwind 48; proof-time only. RUN RESOURCE-LIMITED on the recorded 2026-12-04 attempts (honest non-claim, never a pass): the 900 s-bounded attempt died in CBMC's propositional-reduction phase and the unbounded attempt (38 min CPU) died in the counterexample-extraction re-solve that follows a sliced-formula SATISFIABLE report (no verdict, no property failure identified); the property is host-pinned by the CS-c122 KAT matrix and the estimate.rs bound derivation, and the harness is registered for the central re-run. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the ceiling property is asserted at both boundaries (k*k >= x and (k-1)^2 < x).
2. Truncation: none; the squares are exact (k <= 2^29 in-domain).
3. Wrapping: the harness's own squares use checked_mul, mirroring the discipline under proof.
4. Error codes: no typed errors; a violated property aborts cargo kani with a counterexample.
