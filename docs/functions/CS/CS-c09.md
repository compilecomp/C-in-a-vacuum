# ProcessTable::lookup

Function ID: CS-c09 (domain CS)

## Tier 1: Beginner

Resolves a process identifier to its state and credentials; fails closed on anything else.

## Tier 2: Silicon Reality

O(1): one bounds check, one occupancy check, one generation compare, two field reads; exactly the fail-closed validation lower bound. Mirrors the capability table's lookup discipline so both kernel boundaries classify untrusted identifiers identically.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidPid, PidEmpty, StalePid; no other outcome exists for any u64 identifier.
