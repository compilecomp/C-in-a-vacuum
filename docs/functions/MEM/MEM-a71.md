# AddressSpace::split_leaf_2m

Function ID: MEM-a71 (domain MEM)

## Tier 1: Beginner

Demotes one 2 MiB leaf into its 512 constituent 4 KiB mappings with the same permissions and physically contiguous 4 KiB strides, so the cumulative translation of the range is exactly preserved. The child page table is allocated and fully written before it is linked in one store; exactly one invalidation event with the Split reason is queued before any mutation, and any failure returns the fresh table to the free list with the whole arena byte-identical.

## Tier 2: Silicon Reality

O(index_count - 2) read-only walk levels, one table allocation, one O(512) fill with per-entry checked arithmetic, O(1) enqueue and link; the abort path is one O(512) scrub. The whole child run is pre-validated (flags through the minting gate, the run top inside the encodable window) while the operation is still read-only, so the fill loop is failure-free by construction and the observable mutation is one store. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; ArenaExhausted and TlbFull abort with byte-identical state, and the scrubbed release leaves no partially filled table.
2. Truncation: a child address that would leave the 52-bit window is refused before allocation, never wrapped.
3. Wrapping: the child-run arithmetic is checked_add and checked_mul with typed refusals.
4. Error codes: NonCanonical or NonCanonical57, Unaligned, NotMapped, GranularityMismatch, InvalidEntry (a class-misaligned leaf base), InvalidFlags, ArenaExhausted, TlbFull.
