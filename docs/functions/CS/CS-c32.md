# test_table_rejects_invalid_backing

Function ID: CS-c32 (domain CS)

## Tier 1: Beginner

Checks that a zero-length backing store and one over the encoding ceiling are rejected, and that a ceiling-sized backing store is accepted with zero live threads.

## Tier 2: Silicon Reality

O(1) validation assertions over three constructions: empty, MAX_TABLE_CAPACITY + 1 (rejected), and exactly MAX_TABLE_CAPACITY (accepted, capacity and both accounting witnesses zero). Transient O(MAX_TABLE_CAPACITY) test-side allocation; the code under test stays allocation-free.

## Silent Failure Checklist

1. Fallbacks: none; every construction is asserted to an exact outcome.
2. Truncation: the ceiling test pins the 65536-slot limit of the 16-bit slot-index encoding.
3. Wrapping: none.
4. Error codes: InvalidArgument for both rejection cases.
