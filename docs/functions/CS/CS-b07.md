# test_free_list_lifo_reuse

Function ID: CS-b07 (domain CS)

## Tier 1: Beginner

A test that the table hands out the most recently freed slot first, and reports exhaustion exactly when the table fills again.

## Tier 2: Silicon Reality

Four slots are filled, exhaustion is asserted, two slots are revoked in a known order, and the next two allocations must return them in reverse order (LIFO), after which exhaustion returns; this pins the allocation-order contract of the intrusive free list (ticket CEP-13) that replaced the first-fit scan, including the exact exhaustion classification.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted.
2. Truncation: none; slot indices are compared exactly.
3. Wrapping: none; the counters stay within capacity.
4. Error codes: TableFull is asserted at both full-capacity points; any other classification fails the test.
