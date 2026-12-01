# proof_semaphore_bounds

Function ID: CS-b25 (domain CS)

## Tier 1: Beginner

A Kani harness proving the semaphore's count can never leave the range [0, SEM_MAX], no thread can sleep while a permit sits unclaimed, every operation performs exactly its declared transition (count or queue, never both), and no input sequence can make the arithmetic panic.

## Tier 2: Silicon Reality

Bounded model check over 5 nondeterministically chosen acquire/release operations from a symbolic initial count in [0, SEM_MAX] with symbolic u64 waiter ids on a 4-slot wait backing; after every operation the harness asserts the count bounds, the queued-implies-zero-count invariant (the no-lost-permit property of the direct handoff), and the exact per-arm transitions: counting acquire decrements by one, enqueueing acquire queues exactly one, handoff release dequeues exactly one without touching the count, counting release increments by one, and every refusal is transactional. Unwind 12 covers the 5-step loop. Overflow freedom (the panic-check) is Kani's debug-assertion checking over all symbolic paths, which is the arithmetic half of the bound proof. The LOCK CMPXCHG/LOCK INC realization and retry loops are the port's scope (ticket CEP-96). Bounds and result status are registered in verification/proof-registry.json.

## Silent Failure Checklist

1. Fallbacks: none; every arm asserts the exact transition or the exact unchanged state.
2. Truncation: none; the count and waiter counts are whole values.
3. Wrapping: the count stays in [0, SEM_MAX] and the increments/decrements are guarded; an unguarded path would be a panic or a bound failure.
4. Error codes: QueueFull, DuplicateWaiter, and SemaphoreMax are the only accepted refusal classifications; assertion failures abort cargo kani with a counterexample; the result is recorded only from an actual run (recorded central run 2026-12-01: VERIFIED, 0 failed checks; log verification/evidence/kani/).
