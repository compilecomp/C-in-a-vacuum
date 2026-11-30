# test_subtree_rejects_small_worklist

Function ID: CS-b10 (domain CS)

## Tier 1: Beginner

A test that an undersized scratch array is rejected with a typed error and changes nothing.

## Tier 2: Silicon Reality

A 4-slot table with a live root and a derived child receives a 2-entry worklist; the call must classify as WorklistTooSmall, and the complete state witness (slots, counter, free-head) must be bit-for-bit unchanged, pinning the caller-scratch contract and the transactionality of its rejection.

## Silent Failure Checklist

1. Fallbacks: none; the rejection is a typed classification, not a silent skip.
2. Truncation: the undersized worklist is the input under test; no truncation occurs because the call refuses to run.
3. Wrapping: none.
4. Error codes: WorklistTooSmall is the only acceptable classification; state mutation on the error path fails the assertion.
