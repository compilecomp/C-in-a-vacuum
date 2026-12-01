# test_transactionality_matrix

Function ID: CS-c60 (domain CS)

## Tier 1: Beginner

A test that, for every primitive, applies each failing operation against a boundary or contended state and proves the complete state is unchanged after every refusal: ticket counters, the full mutex state, the queue length plus drained order, the condvar sequence and waiter count, and the semaphore count and waiter count.

## Tier 2: Silicon Reality

One matrix over all five models, each placed in its refusal-rich state first: the ticket lock at the u32 ceiling (acquire refusal), the mutex held (foreign lock, foreign unlock) then unlocked (holder-less unlock), the wait queue with two queued ids (duplicate push, undersized wake; the subsequent drain order witnesses the contents), the condvar with two registered waiters (duplicate registration, undersized broadcast), the semaphore at the count ceiling (release refusal) and at zero with a queued waiter (duplicate acquire). The state witnesses are tuples or full enum values compared after every refusal, so any partial mutation fails; this is the mechanical complement to the per-harness transactionality assertions in the Kani proofs.

## Silent Failure Checklist

1. Fallbacks: none; every refusal must leave the exact prior state.
2. Truncation: none; all witnesses are whole values or full drained sequences.
3. Wrapping: the ceiling states (u32 ticket counter, SEM_MAX count) pin the refusal side of the wrap boundaries.
4. Error codes: TicketOverflow, NotOwner, MutexHeld, NotHeld, DuplicateWaiter, InvalidArgument, and SemaphoreMax, each at its declared boundary (the QueueFull refusal's transactionality is pinned by test_wait_queue_duplicate_push_and_wake_bounds and the ring-wrap scenario); anything else fails the test.
