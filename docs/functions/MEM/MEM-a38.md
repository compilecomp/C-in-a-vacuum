# AddressSpace::map_2m

Function ID: MEM-a38 (domain MEM)

## Tier 1: Beginner

Maps one 2 MiB large page at the page-directory level: it validates the address (canonical, 2 MiB-aligned on both virtual and physical sides, physical outside the pool), then writes a PS-bit leaf; a free target slot of an existing page directory takes the leaf directly with no allocation. Overlap is refused in both directions (an existing 2 MiB leaf is a double map; any occupied 4 KiB slot under the range is an overlap), and any failure rolls back every table the call allocated.

## Tier 2: Silicon Reality

O(2) walk levels (PML4, PDPT) plus, when a page table occupies the target PD slot, one O(512) occupancy scan deciding the overlap and one O(512) scrub when the empty table is released as the leaf replaces its pointer; the deepest fresh allocation is two tables (PDPT, PD) recorded for rollback, and an allocation that cannot be linked is released before the error propagates, so arena exhaustion mid-walk leaves no partial hierarchy. The both-direction overlap rule is exact: a 4 KiB map under a 2 MiB leaf is refused by the 4 KiB walk, and a 2 MiB leaf over occupied 4 KiB slots is refused here, because the leaf would silently drop those mappings. Huge-page demotion and promotion are out of scope (ticket CEP-100).

## Silent Failure Checklist

1. Fallbacks: none; every refusal leaves byte-identical state, including the exhaustion path.
2. Truncation: 2 MiB alignment is checked on the physical address before encoding; out-of-window bits are refused.
3. Wrapping: the fresh-table record is bounded by the two-level walk depth.
4. Error codes: InvalidFlags, NonCanonical, Unaligned, InvalidAddress, PaInPool, InvalidEntry, DoubleMap, Overlap, ArenaExhausted.
