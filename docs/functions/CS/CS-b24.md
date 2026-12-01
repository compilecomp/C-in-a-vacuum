# proof_wait_queue_fifo_wake

Function ID: CS-b24 (domain CS)

## Tier 1: Beginner

A Kani harness proving the wait queue wakes waiters in exactly the order they arrived: over any (bounded) sequence of pushes and pops with arbitrary thread ids, every pop returns the oldest waiter, the queue length always matches an independent mirror, and a final bulk wake drains the queue in arrival order.

## Tier 2: Silicon Reality

Bounded model check over 4 operations on a 4-slot ring with symbolic u64 ids (duplicates and capacity exhaustion exercise the typed refusals, whose arms assert transactionality against the mirror); the harness keeps its own FIFO mirror array and shifts it on every pop, so the ring implementation is checked against an independently coded model, which is the honest way to prove the ring never reorders, skips, or duplicates a waiter. The final wake_n(n) over a 4-slot buffer must return exactly the mirror length and reproduce the mirror order. Unwind 16 covers the 4-step operation loop, the mirror shift loop, and the final comparison loops. The queue's plain-store realization under the owning primitive's critical section is the port's scope (ticket CEP-96). Bounds and result status are registered in verification/proof-registry.json.

## Silent Failure Checklist

1. Fallbacks: none; the mirror is an independent witness, not reuse of the ring logic.
2. Truncation: none; the mirror and the wake buffer both cover the 4-slot bound exactly.
3. Wrapping: the ring head wraps modulo capacity only on guarded paths (count > 0); a mis-guarded wrap would fail the order assertions.
4. Error codes: DuplicateWaiter and QueueFull are the only accepted push classifications; assertion failures abort cargo kani with a counterexample; the result is recorded only from an actual run (recorded central run 2026-12-01: VERIFIED, 0 failed checks; log verification/evidence/kani/).
