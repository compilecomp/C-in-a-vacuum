# TypedSlab::alloc_typed

Function ID: MEM-a109 (domain MEM)

## Tier 1: Beginner

Allocates through the registered constructor and stamps the allocating type's tag (ticket CEP-105): the generic SlotInit implementation's compile-time footprint check guarantees the object fits the slot, the init hook's failure rolls the allocation back exactly (the slot returns to the free list with no stamp), and the stamp written is exactly the type's digest.

## Tier 2: Silicon Reality

The slab's O(1) alloc plus the constructor hook and one tag write; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a failing constructor propagates its error verbatim with full rollback.
2. Truncation: the footprint check is compile-time; the init hook sees the full slot.
3. Wrapping: the tag is the u64 digest.
4. Error codes: the slab taxonomy plus the constructor's own propagated error.
