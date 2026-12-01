# test_semaphore_bounds_and_waiter_handoff

Function ID: CS-c58 (domain CS)

## Tier 1: Beginner

A test that a negative initial count is refused, releasing at the maximum count fails with a typed error, acquiring takes a permit from the count, and when the count is zero the waiters queue up and receive permits directly, oldest first, without the count ever moving.

## Tier 2: Silicon Reality

Two semaphore instances walk both arms of both transitions: the ceiling instance (initial SEM_MAX = i32::MAX) pins the release refusal with the count as witness and the counting acquire's decrement; the zero instance pins the enqueue path (Ok(false) twice), the direct FIFO handoff (release returns the front waiter's id while the count stays zero: the no-lost-permit property), and the transition back to counting once the queue is empty. The construction check on the initial count is the only structural bound (SEM_MAX is the i32 field's own maximum, so the upper bound is unrepresentable rather than checked); the increment and decrement guards keep the count in [0, SEM_MAX] (harness CS-b25 covers the symbolic-sequence version).

## Silent Failure Checklist

1. Fallbacks: none; the handoff returns the woken id rather than silently parking a permit.
2. Truncation: none; counts and ids are whole values.
3. Wrapping: the ceiling refusal keeps the count from overflowing; the count-zero enqueue keeps it from underflowing.
4. Error codes: InvalidArgument for the negative initial count and SemaphoreMax at the ceiling, both with state unchanged; anything else fails the test.
