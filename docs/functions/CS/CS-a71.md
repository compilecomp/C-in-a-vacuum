# civ-sync SyncError

Function ID: CS-a71 (domain CS)

## Tier 1: Beginner

The error type every synchronization model returns instead of panicking. It has ten variants, one per failure mode: structurally invalid arguments, the ticket-counter ceiling, holder-less release, mutex contention by another owner, unlock by a non-owner, the recursion bound, a duplicate waiter, wait-queue capacity exhaustion, the condition-variable sequence ceiling, and the semaphore count ceiling.

## Tier 2: Silicon Reality

Constructing a variant is O(1) with no allocation; Display renders one fixed string per variant (longest 45 bytes) through a match plus one write_str, so diagnostics cost is bounded and deterministic (standards 25.3.1 analog). The variants classify the state-machine refusals of the linearized transitions in the ticket lock (LOCK XADD counters), mutex (LOCK CMPXCHG/XCHG state word), wait queue (plain stores under the owner's critical section), condition variable (LOCK XADD sequence word), and semaphore (LOCK CMPXCHG/LOCK INC count word); the model boundary is that these instructions are the kernel port's scope (ticket CEP-96), so the error set is the model-level contract the port must preserve. Every refusal is transactional, which the transactionality matrix (CS-c60) witnesses.

## Silent Failure Checklist

1. Fallbacks: none; no variant silently substitutes a default behavior.
2. Truncation: none; no numeric conversion occurs in this type.
3. Wrapping: none; the overflow-adjacent variants (TicketOverflow, SequenceOverflow, RecursionLimit, SemaphoreMax) report the guarded counter states, they never wrap them.
4. Error codes: InvalidArgument, TicketOverflow, NotHeld, MutexHeld, NotOwner, RecursionLimit, DuplicateWaiter, QueueFull, SequenceOverflow, SemaphoreMax; classification pinned by the adversarial suite in tests/sync_tests.rs plus the sequence-ceiling unit test in src/condvar.rs.
