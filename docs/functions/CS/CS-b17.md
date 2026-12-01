# proof_enqueue_dequeue_conservation

Function ID: CS-b17 (domain CS)

## Tier 1: Beginner

A Kani harness proving that threads can neither vanish nor appear from nowhere: after any bounded sequence of add and remove operations, every thread that comes out of the queue was put in earlier, exactly once, and nothing that went in is lost.

## Tier 2: Silicon Reality

Bounded model: 3 nondeterministic operations, each an enqueue at a symbolic u8 level (the full range, so the fail-closed arm is exercised) or a dequeue, with symbolic u64 identifiers (duplicates model the DuplicateThread rejection); the full 1024-slot backing required by the public constructor. A fixed shadow multiset cross-checks every dequeued identifier with a linear probe. The property: the full drain matches the shadow multiset exactly once each and the runnable counter ends at zero. Unwind 24 covers the 16-level scans. Result: RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; the equation size of the fixed 16x64 geometry exceeds the solver budget; the property is NOT established by that run and is not claimed; rerun on a larger runner to discharge).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; identifiers are compared as full u64 values.
3. Wrapping: none in the harness logic; the queue's own arithmetic is modulo-reduced and saturating.
4. Error codes: harness panics mark broken preconditions; a property violation aborts cargo kani with a counterexample.
