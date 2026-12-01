# test_condvar_lost_wakeup_sequence

Function ID: CS-c59 (domain CS)

## Tier 1: Beginner

A test that a signal with nobody waiting still advances the signal counter (so a waiter checking the counter afterwards can detect it), a signal with waiters wakes exactly the oldest one, broadcast wakes everyone left in order, and duplicate registration plus a too-small broadcast buffer both fail without waking anyone.

## Tier 2: Silicon Reality

The scenario walks the documented lost-wakeup protocol end to end: read the sequence, signal with no waiters, observe the sequence advance (the recheck a real waiter performs between its predicate check and its registration), register two waiters, signal (exactly the front wakes, sequence advances by one), broadcast the remainder (drain in FIFO order), then the refusal arms (duplicate registration and a 1-entry buffer against 2 waiters, both transactional with the sequence and waiter count as witness). The sequence increments model the LOCK XADD accounting word whose Release increment pairs with the waiter's Acquire reads in the port (ticket CEP-96).

## Silent Failure Checklist

1. Fallbacks: none; a no-waiter signal is recorded in the sequence, never dropped.
2. Truncation: none; the sequence and waiter ids are whole values.
3. Wrapping: the sequence advances by ones well inside u64; the ceiling is covered by harness CS-b26's state witness.
4. Error codes: DuplicateWaiter for the double registration and InvalidArgument for the undersized broadcast buffer, both with state unchanged; anything else fails the test.
