# proof_thread_state_machine_total

Function ID: CS-b12 (domain CS)

## Tier 1: Beginner

A Kani harness proving the lifecycle transition table is total: legal transitions land exactly, illegal ones return a typed error with the entry byte-identical, and no input panics.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table, one spawned thread, symbolic source and target states over all six lifecycle variants, a symbolic full-u64 exit code, and a symbolic block reason; unwind 16 covers the predicate arms. Pins the biconditional (transition succeeds iff can_transition allows) and entry-identity on refusal. Result: VERIFIED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; 0 of 704 failed; log verification/evidence/kani/proof_thread_state_machine_total.log).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (4 slots, six states) is declared in the registry entry.
3. Wrapping: none.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
