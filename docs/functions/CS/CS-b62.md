# proof_barrier_generation_conservation

Function ID: CS-b62 (domain CS)

## Tier 1: Beginner

Kani harness for the barrier (ticket CEP-98): over the bounded model, the generation advances by exactly one per leader release, the leader is exactly the arrival that completes the party count, the wake set is the full FIFO of parked ids, and every refusal (duplicate, capacity, undersized buffer) leaves arrivals and generation byte-identical.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; VERIFIED/RESOURCE-LIMITED per the recorded cargo kani run (kani 0.68.0/CBMC 6.11.0, log in verification/evidence/kani/). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the leader count is exact.
2. Truncation: none; the wake set is the full queue.
3. Wrapping: the generation advance is guarded.
4. Error codes: the refusal classes asserted on their exact arms.
