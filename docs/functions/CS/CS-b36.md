# proof_deferred_drain_fifo

Function ID: CS-b36 (domain CS)

## Tier 1: Beginner

Kani harness proving deferred raises enqueue in order, the capacity exhaustion refuses the whole raise transactionally, and the drain returns exactly the enqueued items in FIFO order with their identifiers and work tokens.

## Tier 2: Silicon Reality

Bounded model check over a two-slot deferred ring with two enqueued items carrying symbolic work tokens, one refused raise (asserting the accounting and the ring are byte-identical across the refusal), and a full drain whose sink order and payload fidelity are asserted item by item; unwind 16. Pins single delivery: the ring is empty after the drain. VERIFIED (recorded cargo kani run 2026-12-01, 2 vCPU/4 GiB: 1027 checks, 0 failed).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (two deferred slots, two enqueues) is declared in the registry entry.
3. Wrapping: the tail index arithmetic is modulo the fixed nonzero capacity.
4. Error codes: DeferredFull is asserted as the exact and only failure of the overflowed raise; unexpected classes panic the harness.
