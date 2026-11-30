# test_full_lifecycle_walk

Function ID: CS-c23 (domain CS)

## Tier 1: Beginner

A test that walks the full legal lifecycle and rejects every illegal transition attempted along the way.

## Tier 2: Silicon Reality

Ready to Running to Blocked to Ready to Suspended to Ready to Running to Suspended to Ready to Running to Terminated, with an illegal transition asserted at every intermediate state (block from Ready, dispatch from Blocked, dispatch from Suspended, leaving Terminated). Pins the legal-transition predicate exactly.

## Silent Failure Checklist

1. Fallbacks: none; refusal is the specified behavior.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: IllegalTransition for every illegal attempt; exit_status records the exit code.
