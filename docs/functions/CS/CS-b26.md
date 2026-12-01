# proof_condvar_signal_seq_monotonic

Function ID: CS-b26 (domain CS)

## Tier 1: Beginner

A Kani harness proving the condition variable's wakeup accounting: the signal sequence only moves forward, every signal advances it by exactly one whether or not anyone is waiting (so a signal can never be lost), a signal wakes exactly the front waiter, registration never touches the sequence, and at the u64 ceiling the signal fails closed without changing anything.

## Tier 2: Silicon Reality

Bounded model check over 4 nondeterministically chosen register/signal operations with symbolic u64 thread ids on a 4-slot waiter backing; the harness asserts the per-arm exactness (waking signal counts once and dequeues one, no-waiter signal counts once and dequeues none, registration counts never) and sequence monotonicity after every step. The u64::MAX ceiling is reached through the crate-visible signal_seq state witness (2^64 live signals are outside any bound, so the ceiling is set directly, the same restoration pattern as the ticket-lock boundary), and the ceiling arm asserts the SequenceOverflow refusal wakes nobody and does not wrap the accounting. Unwind 10 covers the 4-step loop. The LOCK XADD realization of the paired increment-and-dequeue and its Release/Acquire pairing with the waiter's sequence reads are the port's scope (ticket CEP-96). Bounds and result status are registered in verification/proof-registry.json.

## Silent Failure Checklist

1. Fallbacks: none; a signal is delivered or permanently recorded, never dropped.
2. Truncation: none; the sequence and waiter counts are whole values.
3. Wrapping: the sequence never wraps (guarded increment; the ceiling arm proves the refusal).
4. Error codes: DuplicateWaiter, QueueFull, and SequenceOverflow are the only accepted refusal classifications; assertion failures abort cargo kani with a counterexample; the result is recorded only from an actual run (recorded central run 2026-12-01: VERIFIED, 0 failed checks; log verification/evidence/kani/).
