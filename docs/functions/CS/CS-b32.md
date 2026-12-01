# proof_vector_alloc_unique

Function ID: CS-b32 (domain CS)

## Tier 1: Beginner

Kani harness proving the vector allocator never hands out one vector twice while live, never hands out or accepts a reserved vector, classifies every refusal exactly, and keeps the population equal to the reservation plus the live set.

## Tier 2: Silicon Reality

Bounded model check over three symbolic operations (free, specific claim, lowest-free allocate) with symbolic u8 vectors spanning the full 256-vector space, tracked against a shadow multiset; unwind 16. Pins the biconditionals (VectorReserved exactly for reserved arguments, VectorInUse exactly for live claims, VectorNotAllocated exactly for free vectors) and the population identity at every step. VERIFIED (recorded cargo kani run 2026-12-01, 2 vCPU/4 GiB: 392 checks, 0 failed).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (three operations) is declared in the registry entry.
3. Wrapping: covered: the shadow arithmetic is total on reachable paths (guarded increments and decrements).
4. Error codes: unexpected error classes panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
