# AddressSpace::map_1g

Function ID: MEM-a69 (domain MEM)

## Tier 1: Beginner

Maps one 1 GiB huge page at the PDPT level. The virtual address must be canonical for the space's mode and 1 GiB-aligned; the physical address must be 1 GiB-aligned, inside the 52-bit window, and outside the page-table pool; the flags must pass validation with the large-page flag clear because the operation sets the PS bit itself. An existing 1 GiB leaf at the slot is a double map, and any occupied 2 MiB or 4 KiB slot under the range is refused, because the leaf would silently drop those mappings.

## Tier 2: Silicon Reality

O(index_count - 3) walk levels (2 in 4-level mode, one table intermediate at most in each) plus one O(512) occupancy scan when a page directory occupies the target PDPT slot and one O(512) scrub when that empty table is released as the leaf replaces its pointer; rollback O(fresh tables * 512). Routing the third leaf class through the unified mapping engine keeps its transactional and overlap behavior byte-identical with the 4 KiB and 2 MiB paths at both level counts. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal leaves byte-identical state, including the exhaustion path with full rollback.
2. Truncation: the 1 GiB alignment and the 52-bit window are checked before encoding; misaligned or overflowing frames are refused.
3. Wrapping: slot indices are shift-masked into 0..=511.
4. Error codes: InvalidFlags, NonCanonical or NonCanonical57, Unaligned, InvalidAddress, PaInPool, Overlap (a covering 2 MiB leaf or occupied finer mappings), DoubleMap, ArenaExhausted.
