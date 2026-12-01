# AddressSpace::map_4k

Function ID: MEM-a34 (domain MEM)

## Tier 1: Beginner

Maps one 4 KiB page: it validates the virtual address (canonical, 4 KiB-aligned), the physical address (encodable window, outside the page-table pool), and the flags, then walks PML4 to PT, allocating intermediate tables on demand, and writes the leaf. Any failure rolls back every table the call allocated, so a refused map leaves the hierarchy exactly as it was.

## Tier 2: Silicon Reality

Warm path O(4) table levels with O(1) work per level and one O(1) leaf write; a deepest first map on empty space allocates exactly three fresh tables (PDPT, PD, PT) recorded in a fixed three-slot rollback record, so the mapping is allocation-free beyond the arena itself. Error paths cost O(fresh tables * 512) for the release scrubs. Double-map and overlap refusals happen before the leaf write; arena exhaustion mid-walk rolls back every fresh table by clearing each parent slot and releasing the table it linked. Pool exclusion (physical addresses below the arena's pool limit) prevents mapping page-table frames as data pages. The rollback path is the discharge of the no-partial-table obligation.

## Silent Failure Checklist

1. Fallbacks: none; refused arguments return typed errors with byte-identical state.
2. Truncation: out-of-window physical addresses are refused, never masked into the entry.
3. Wrapping: slot indices are masked 9-bit values; the rollback record is bounded by the structural walk depth.
4. Error codes: NonCanonical, Unaligned, InvalidFlags, InvalidAddress, PaInPool, Overlap (a 2 MiB leaf covers the page), DoubleMap, ArenaExhausted, InvalidEntry.
