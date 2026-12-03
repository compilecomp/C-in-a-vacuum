# LargeHandle::pack

Function ID: MEM-a104 (domain MEM)

## Tier 1: Beginner

Packs a region index and generation into the opaque u64 large-handle encoding (ticket CEP-104): the low bits carry the region index, the high bits the generation, mirroring the slab handle encoding so both authority models share one shape.

## Tier 2: Silicon Reality

O(1); const fn. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; plain data encoding.
2. Truncation: the region index and generation are each 32 bits, the registry capacity bound keeps the index in range.
3. Wrapping: the generation wraps in the u32 domain; the no-reuse argument is the free path's.
4. Error codes: none; validation happens at resolution.
