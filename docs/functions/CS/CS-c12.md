# proof_process_state_machine_total

Function ID: CS-c12 (domain CS)

## Tier 1: Beginner

A Kani harness proving the lifecycle transition table is total: legal transitions land exactly, every other identifier fails closed with a typed classification, and no input panics.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot table, one created process, a symbolic target state across all five lifecycle states, and a symbolic full-u64 identifier; unwind 16 covers the predicate arms. Pins the biconditional (transition succeeds iff can_transition allows) and the fail-closed classification of every non-live identifier. Evidence class E2 within the declared bound.

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (4 slots) is declared in the registry entry.
3. Wrapping: none.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani.
