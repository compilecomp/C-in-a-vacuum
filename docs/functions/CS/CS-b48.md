# proof_ring_sequence_fifo_and_bound

Function ID: CS-b48 (domain CS)

## Tier 1: Beginner

A Kani harness proving the ring's core invariants under bounded nondeterministic operation sequences and both overflow policies: every successful log's sequence strictly increases, the live length never exceeds capacity and matches a shadow FIFO after every step, the drain order is exactly the log order, RingFull happens only at capacity under FailClosed, and the payload passes through verbatim.

## Tier 2: Silicon Reality

Bounded model check: a 3-slot ring over 4 nondeterministic log-or-pop operations with a symbolic policy and a symbolic timestamp token; a shadow array tracks the live FIFO of sequences (eviction drops the shadow head exactly when the ring evicts). The harness asserts the monotonicity comparison after every successful log, the length agreement and bound after every step, the RingFull classification (fail-closed only, capacity only), the timestamp passthrough on every pop, the FIFO sequence order on the final drain, and exact emptiness after it. Unwind 16 covers the 4-step loops. VERIFIED (recorded run, kani 0.68.0 / CBMC 6.11.0): all checks UNSAT-class within the bound; log in verification/evidence/kani/proof_ring_sequence_fifo_and_bound.log. The sequence ceiling is unreachable within the bound and covered by test CS-c105 through the restoration constructor, the declared refinement note.

## Silent Failure Checklist

1. Fallbacks: none; the shadow agreement means no record is lost or duplicated without the proof failing.
2. Truncation: none; sequences and payloads are compared whole.
3. Wrapping: monotonicity is the proven property (strict increase); the ceiling arm is the declared out-of-bound gap covered by the host test.
4. Error codes: RingFull and its exact conditions are proven; no other failure is reachable within the bound.
