# test_table_rejects_invalid_backing

Function ID: CS-c20 (domain CS)

## Tier 1: Beginner

A test that a zero-length backing store is rejected at construction.

## Tier 2: Silicon Reality

Pins the InvalidArgument classification for the degenerate backing store; the over-ceiling arm is unreachable on 64-bit hosts and is the declared host-bound gap covered by the u32 ceiling contract.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidArgument is the only acceptable classification.
