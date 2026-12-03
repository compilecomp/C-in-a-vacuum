# test_typed_rollback_and_hooks

Function ID: MEM-c31 (domain MEM)

## Tier 1: Beginner

Adversarial hook-ordering matrix (ticket CEP-105): zero-on-alloc clears before the constructor runs (the constructor's bytes survive), the destructor runs before the poison fill with poison on (the marker is overwritten) and survives release with poison off, and a failing constructor rolls back the live count and the free-list head exactly.

## Tier 2: Silicon Reality

Host test target; offline; ordering-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the ordering is observed by markers.
2. Truncation: the probe walks the full slot.
3. Wrapping: none; the markers are bytes.
4. Error codes: the slab taxonomy; the constructor's propagated error.
