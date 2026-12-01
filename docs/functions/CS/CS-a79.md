# Semaphore::acquire

Function ID: CS-a79 (domain CS)

## Tier 1: Beginner

Takes a permit. If at least one permit is counted, the count drops by one and the call reports success. If the count is zero, the caller's thread id joins the wait queue and the call reports "queued"; the caller then decides what blocking means.

## Tier 2: Silicon Reality

O(1) on the counting path; O(waiters) on the enqueue path for the duplicate scan; allocation-free. The linearization point differs by arm and is documented per arm: with count > 0 it is the count decrement, intended x86-64 mapping LOCK CMPXCHG on the count word (compare count > 0, store count - 1) in a retry loop that is the port's scope (ticket CEP-96), modeled memory-ordering contract Acquire on the successful decrement; with count == 0 it is the waiter's entry into the FIFO queue, plain stores under the queue's guarding critical section. The boolean result separates "permit held" from "queued for a permit" so the caller's blocking policy (outside the model) has an exact input. The count-then-queue split preserves the no-lost-permit invariant: a permit is either counted or owned by exactly one dequeued waiter, never both and never neither, pinned with the [0, SEM_MAX] bounds by harness CS-b25.

## Silent Failure Checklist

1. Fallbacks: none; Ok(false) is a queued acquire, not a failed one, and refusals are typed.
2. Truncation: none; the waiter id and the count are stored whole.
3. Wrapping: the count never leaves [0, SEM_MAX]; the decrement is guarded by count > 0 (harness CS-b25).
4. Error codes: QueueFull when the wait backing is exhausted and DuplicateWaiter when the id is already queued, both with count and queue unchanged.
