# test_1g_leaf_matrix

Function ID: MEM-c15 (domain MEM)

## Tier 1: Beginner

Unit and property test: the adversarial matrix of the 1 GiB leaf surface. It covers the argument refusal family (misalignment at 4 KiB and 2 MiB offsets, non-canonical addresses, misaligned, overflowing, and pool-aliased physical bases, refused flag arguments including the structural large-page flag), the double map with byte equality, the cross-granularity overlap family in both directions against 4 KiB and 2 MiB mappings, permission replacement preserving the physical address and the PS bit, the empty-slot placement in an existing PDPT, the exact unmap with the HugePage event, and the ring-full abort with byte-identical state.

## Tier 2: Silicon Reality

The transactionality asserts compare whole backing snapshots (12 tables, 6144 words) across every refusal, so a partial write anywhere fails the matrix. The overlap family exercises both directions: the leaf refusing finer maps under it, and finer mappings refusing the leaf over them, with the finer mappings asserted to survive. The ring-full family maps 17 pages, unmaps 16 to fill the ring, and proves the 1 GiB unmap aborts byte-identically until a drain. Happy-path content is the placement and round-trip baseline inside the adversarial family, under the reality-curve budget.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: misaligned and beyond-52-bit physical bases are asserted refused, the no-truncation property.
3. Wrapping: the pool floor (physical zero) is the aliasing extreme of the family.
4. Error codes: Unaligned, NonCanonical, InvalidAddress, PaInPool, InvalidFlags, DoubleMap, Overlap, GranularityMismatch, NotMapped, and TlbFull are pinned by name.
