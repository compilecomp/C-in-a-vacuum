# Semaphore::release

Function ID: CS-a80 (domain CS)

## Tier 1: Beginner

Gives back a permit. If a thread is waiting, the permit goes directly to the oldest waiter and the count stays at zero. Otherwise the count increases by one, unless it is already at the maximum, in which case the call fails with a typed error.

## Tier 2: Silicon Reality

O(1): one queue pop or one guarded increment; allocation-free. The linearization point differs by arm and is documented per arm: with a waiter queued it is the direct handoff (the dequeue of the FIFO-front waiter, count unchanged; plain loads and stores under the queue's guarding critical section in the port) which removes the permit-loss window between counting and waking, because the permit transfers without ever sitting unclaimed in the counter; without a waiter it is the count increment, intended x86-64 mapping LOCK INC (or LOCK XADD where the old value is consumed) guarded by the SEM_MAX check, modeled memory-ordering contract Release. SEM_MAX is i32::MAX (2^31 - 1), the widest bound the i32 count field can represent, so the model's ceiling is exactly the field's capacity; the guarded increment keeps the count inside [0, SEM_MAX] over bounded symbolic sequences (harness CS-b25).

## Silent Failure Checklist

1. Fallbacks: none; a waiter is always served before the counter is touched.
2. Truncation: none; the woken id and the count are whole values.
3. Wrapping: the increment is guarded by the SEM_MAX check, so the count never overflows into a permit-forging negative value (harness CS-b25).
4. Error codes: SemaphoreMax when the count is at SEM_MAX with no waiter to take the permit, state unchanged.
