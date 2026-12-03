# AddressSpace::split_leaf_1g

Function ID: MEM-a72 (domain MEM)

## Tier 1: Beginner

Demotes one 1 GiB leaf into its 512 constituent 2 MiB leaves (each a PS-set page-directory leaf) with the same permissions and physically contiguous 2 MiB strides, preserving the cumulative translation exactly. The child page directory is allocated and fully written before the single linking store; exactly one Split invalidation is queued before any mutation; every failure releases the fresh table back to the free list with the arena byte-identical.

## Tier 2: Silicon Reality

O(index_count - 3) read-only walk levels, one table allocation, one O(512) fill of PS-set 2 MiB leaves with per-entry checked arithmetic, O(1) enqueue and link; the abort path is one O(512) scrub. The PS bit lands at the page-directory level, the only legal position for the 2 MiB class. Chained with split_leaf_2m this reaches 4 KiB granularity without ever dropping a translation. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every abort path is byte-identical (the table is never linked before the final store).
2. Truncation: a child run that would leave the encodable window is refused pre-allocation.
3. Wrapping: checked_add and checked_mul throughout the child-run arithmetic.
4. Error codes: NonCanonical or NonCanonical57, Unaligned, NotMapped, GranularityMismatch, InvalidEntry, InvalidFlags, ArenaExhausted, TlbFull.
