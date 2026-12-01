# Slab::live_popcount

Function ID: MEM-a52 (domain MEM)

## Tier 1: Beginner

Counts the occupied slots by scanning the metadata, independent of the slab's live counter.

## Tier 2: Silicon Reality

O(capacity): one occupancy test per metadata word. This is the second, differently-computed source of truth required by standards 66.1: if the live counter ever drifts from the metadata scan, this witness makes the drift observable instead of silent. The Kani accounting harness and the LCG interleaving test both assert agreement after every operation.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the count is u64 and bounded by capacity (u32 ceiling), so it cannot truncate.
3. Wrapping: no arithmetic beyond a bounded increment.
4. Error codes: none; total function.
