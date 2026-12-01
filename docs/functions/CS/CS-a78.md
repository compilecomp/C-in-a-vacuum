# CondVar::signal

Function ID: CS-a78 (domain CS)

## Tier 1: Beginner

Wakes exactly one waiting thread if any are registered, and always advances the condition variable's signal counter. If no thread is waiting, the counter still advances, which is how a waiter can later prove the signal happened.

## Tier 2: Silicon Reality

O(1): one sequence-overflow check, one queue pop, one checked increment; allocation-free. The linearization point is the paired increment of signal_seq and dequeue of the front waiter as one indivisible transition: that pairing is what makes a signal with no waiter detectable rather than lost (the waiter protocol reads signal_seq before checking its predicate and again after registering; a difference means a signal linearized in between). The intended x86-64 mapping is LOCK XADD on the sequence word (returning the old value for the overflow guard), with the dequeue under the mutex whose predicate the waiters share; the pairing of the mutex critical section with the sequence increment is the port's scope (ticket CEP-96). Modeled memory-ordering contract: the sequence increment is Release and the waiter's reads are Acquire, so the increment's visibility creates the happens-before edge the lost-wakeup protocol depends on. The sequence is u64: after 2^64-1 signals the counter fails closed with SequenceOverflow rather than wrapping the accounting (reached in the model through the crate-visible state witness, harness CS-b26).

## Silent Failure Checklist

1. Fallbacks: none; a signal is delivered to exactly one waiter or permanently recorded in the sequence, never dropped.
2. Truncation: none; the woken id is the full u64.
3. Wrapping: signal_seq never wraps; the increment is guarded by the u64::MAX check and fails closed (harness CS-b26).
4. Error codes: SequenceOverflow at the u64 ceiling with waiters and sequence unchanged; Ok(None) when no waiter is queued (the sequence still advances).
