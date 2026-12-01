# test_full_lifecycle_walk

Function ID: CS-c36 (domain CS)

## Tier 1: Beginner

Walks one thread through the whole lifecycle (embryo, admit, dispatch, block, wake, dispatch, preempt, dispatch, exit, destroy, reap), refusing every illegal transition attempted along the way and checking the accounting and context-token side effects.

## Tier 2: Silicon Reality

O(1) per step over a four-slot table: roughly thirty assertions covering illegal-transition refusals from every state, the block/wake/cpu accounting triple at each edge, context-token validity across block, wake, dispatch, and preemption, the exit code's readability window, and the destroy scrub (StackMissing, discarded code).

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted to an exact outcome.
2. Truncation: none.
3. Wrapping: none in this test; the saturating counters and the checked charge are covered by test_accounting_and_error_display.
4. Error codes: IllegalTransition for every illegal edge attempted; StackMissing after destroy; TidEmpty after reap.
