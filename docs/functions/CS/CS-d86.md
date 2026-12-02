# civ-pci find_msix

Function ID: CS-d86 (domain CS)

## Tier 1: Beginner

Walks the function's capability list looking for the MSI-X capability: the head register either says there is no list or names the first entry; every followed pointer must be nonzero, past the standard header, and aligned, or the walk fails with a named error. Each entry read carries an identifier and the next pointer; the MSI-X identifier ends the walk with the decoded capability (entry count, masked state, table register), a zero next pointer ends it with nothing found, and exhausting the step bound reports a loop — a forged circular chain can never hang the walk.

## Tier 2: Silicon Reality

O(distinct aligned positions) seam reads worst case, each O(1): one header dword per position, and on a hit one word and one dword read whose capability-relative offsets are computed in u16 and bounds-checked against the space (a table register past the space is the offset rejection). The step bound equals the distinct aligned-position count, so every loop is detected; constant memory, no allocation, no state.

## Silent Failure Checklist

1. Fallbacks: none; the no-list terminator and a zero next pointer are documented wire values (nothing found), not silent defaults.
2. Truncation: registers past the 256-byte space are rejected through the offset gate before any backend call.
3. Wrapping: the capability-relative offsets are computed in u16 and compared against the space bound, so no arithmetic can wrap past it.
4. Error codes: BadOffset (head, next, or table register invalid), CapLoopDetected, and nothing-found for every terminating walk without MSI-X.
