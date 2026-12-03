# DeviceSpace::arena

Function ID: MEM-a87 (domain MEM)

## Tier 1: Beginner

Read-only witness of the backing arena: the accounting counters and the raw table words for byte-identity comparisons in tests and proofs. The witness exposes no mutation surface, so the arena stays single-owner. O(1) reference access.

## Tier 2: Silicon Reality

O(1); a reference to the adopted arena. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the witness is exact.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; total accessor.
