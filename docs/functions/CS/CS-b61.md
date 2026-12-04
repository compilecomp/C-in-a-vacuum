# proof_rwlock_mode_classification

Function ID: CS-b61 (domain CS)

## Tier 1: Beginner

Kani harness for the read-write lock state machine (ticket CEP-98): over every symbolic operation sequence within the bounded model, the mode classification is exact (read and write acquisitions, both unlock paths, the writer-preference refusal, and the handoff), the queued-implies-held and no-floating-owner invariants hold, and every refusal leaves the mode and writer queue byte-identical.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; VERIFIED/RESOURCE-LIMITED per the recorded cargo kani run (kani 0.68.0/CBMC 6.11.0, log in verification/evidence/kani/). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every arm is asserted exact.
2. Truncation: none; the queue is bounded by the model's backing.
3. Wrapping: the guarded count arithmetic is checked.
4. Error codes: the refusal classes asserted on their exact arms.
