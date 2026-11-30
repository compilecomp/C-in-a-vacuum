# test_proc_error_display

Function ID: CS-c31 (domain CS)

## Tier 1: Beginner

A test that every error variant and every state name renders as its exact fixed string.

## Tier 2: Silicon Reality

All seven error messages and all five state names are compared literally, pinning the allocation-free diagnostics contract (standards 25.3.1).

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; Display is total over all variants.
