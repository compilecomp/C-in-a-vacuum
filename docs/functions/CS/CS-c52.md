# test_ticket_lock_fairness_order

Function ID: CS-c52 (domain CS)

## Tier 1: Beginner

A test that acquires eight tickets and releases them one at a time, checking that tickets are issued in ascending order, the first ticket is the holder the whole time, and service advances in exact ticket order until the lock is unlocked.

## Tier 2: Silicon Reality

Straight-line O(1) operations: 8 acquires (well inside the 2^32-1 lifetime bound), holder checks after each acquire via the is_holder predicate (equality against the now-serving counter while held), then 8 releases asserting now_serving and pending at every step, and a final handoff check that the second ticket becomes the holder exactly when the first is served. Pins the FIFO fairness and holder-identity contracts that the LOCK XADD port realization (ticket CEP-96) must preserve; the Kani mutual-exclusion core (CS-b22) covers the symbolic-sequence version.

## Silent Failure Checklist

1. Fallbacks: none; every acquire and release must succeed or the test fails.
2. Truncation: none; ticket values are compared as whole u32s.
3. Wrapping: the 8-ticket budget is far below the u32 ceiling; the ceiling itself is covered by test_ticket_lock_overflow_boundary.
4. Error codes: none expected; any error fails the test.
