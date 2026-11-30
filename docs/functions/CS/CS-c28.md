# test_free_list_lifo_reuse

Function ID: CS-c28 (domain CS)

## Tier 1: Beginner

A test that the process-identifier allocator hands out freed slots in LIFO order and reports exhaustion exactly.

## Tier 2: Silicon Reality

Four slots filled, exhaustion asserted, two exited and destroyed, the next two creations must reuse those slots in reverse order, then exhaustion again; pins the allocator-order contract the scheduler increment will consume.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: TableFull at both full-capacity points; anything else fails the test.
