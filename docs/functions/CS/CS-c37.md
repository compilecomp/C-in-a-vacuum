# test_cancel_semantics_and_refusals

Function ID: CS-c37 (domain CS)

## Tier 1: Beginner

Checks that cancellation works from every non-terminal state, records the reserved cancellation code, and that Exited and Reaped threads refuse cancellation without changing state.

## Tier 2: Silicon Reality

O(1) per step over a four-slot table: cancellation from Embryo, Ready, Running, and Blocked with the state and exit code asserted, snapshot comparisons proving the terminal refusals are transactional, and a voluntary exit that a later refused cancel cannot overwrite.

## Silent Failure Checklist

1. Fallbacks: none; every cancellation outcome is asserted exactly.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: IllegalTransition for cancellation of Exited and Reaped threads; the reserved CANCELLED_EXIT_CODE is pinned on every successful cancellation.
