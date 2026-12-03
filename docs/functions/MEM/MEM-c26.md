# test_large_handle_fail_closed

Function ID: MEM-c26 (domain MEM)

## Tier 1: Beginner

Adversarial handle matrix (ticket CEP-104): forged u64 values across the encoding space (u64::MAX, boundary pairs, the null encoding), stale generations (every prior epoch), double frees, cross-instance handles through another registry's validation, and byte-identity of the arena and region table on every refusal.

## Tier 2: Silicon Reality

Host test target; offline; adversary-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every forged value is classified.
2. Truncation: the encoding decode is exact.
3. Wrapping: the u64 space corners are covered.
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle with exact classification.
