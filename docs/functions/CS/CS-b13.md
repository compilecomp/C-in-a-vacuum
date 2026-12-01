# proof_identifier_resolution_fails_closed

Function ID: CS-b13 (domain CS)

## Tier 1: Beginner

A Kani harness proving that any raw u64 thread identifier either resolves to the exact live thread or fails closed with a typed classification, and that operations through forged identifiers never mutate the table.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table with one spawned thread and a symbolic full-u64 identifier; unwind 16. Pins lookup's exact-match-or-typed-error contract, the cancel path through a forged identifier, and the allocated-count invariance on refusal. Result: VERIFIED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; 0 of 578 failed; log verification/evidence/kani/proof_identifier_resolution_fails_closed.log).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the identifier covers the full u64 space.
3. Wrapping: none.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
