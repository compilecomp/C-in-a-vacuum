# proof_reap_closes_identifier

Function ID: CS-b14 (domain CS)

## Tier 1: Beginner

A Kani harness proving that after exit, destroy, and reap, the reaped identifier never resolves again and the fresh allocation reuses the exact slot with the advanced generation.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table, one full teardown cycle with a symbolic exit code, and a symbolic nonzero respawn affinity; unwind 16. Pins the freed slot index, the TidEmpty classification while the slot is free, the exact generation+1 after reuse, and the StaleTid classification afterwards. Result: VERIFIED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; 0 of 806 failed; log verification/evidence/kani/proof_reap_closes_identifier.log).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: the generation is masked to the 48-bit encoding field.
3. Wrapping: one reap advances the generation by exactly one within the 48-bit mask; the 2^48 wrap residual is declared in the crate docs.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
